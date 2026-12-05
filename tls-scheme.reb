Rebol [
    title: "TLS Scheme Implementation"
    file:  %tls-scheme.reb
    license: 'MIT ;= SPDX-License-Identifier
]

; Port operations
do-TLS-open: func [
    ;; Handles the opening/init state for a TLS port, including TLS context creation and certificate loading.
    port [port!]
    /local spec conn config certs ders key
][
    log-debug "OPEN"
    if port/state [return port]
    spec: port/spec

    either port? conn: select spec 'conn [
        ;- reusing already prepared TCP connection      
        spec/host: conn/spec/host
        spec/port: conn/spec/port
        if block? spec/ref [
            spec/ref: rejoin [tls:// any [spec/host ""] ":" spec/port]
        ]
    ][
        ;- opening new low level TCP connection         
        conn: make port! [
            scheme: 'tcp
            host:    spec/host
            port:    spec/port
            ref:     rejoin [tcp:// any [host ""] ":" port]
        ]
        if port/parent [
            conn/state: port/parent/state
        ]
        conn/parent: port
    ]

    either spec/host [
        ;- CLIENT connection ---------------------------
        port/extra: conn/extra: new-TLS-context [
            tcp-port: conn
            tls-port: port
            version: *Protocol-version/TLS1.2
        ]
        port/data: conn/extra/port-data
        conn/awake: :TLS-client-awake
    ][
        ;- SERVER connection ---------------------------
        spec/ref: rejoin [tls://: spec/port]
        port/spec/title: "TLS Server"
        conn/spec/title: "TLS Server (internal)"
        port/state: conn/extra: object [
            TCP-port: conn
            certificates: none
            private-key:  none
            ;; curves for the TLS1.2 ServerKeyExchange (hybrid groups are TLS1.3 only)
            elliptic-curves: exclude decode-list *EllipticCurves :supported-elliptic-curves _ [X25519MLKEM768]
            version: *Protocol-version/TLS1.2
            accepted: make block! 4 ;; client TLS ports with finished handshake (see `pick`)
        ]
        ;? spec
        if config: select spec 'config [
            certs: any [select config 'certificates []]
            unless block? certs [certs: to block! certs]
            ders: copy []
            foreach file certs [
                try/with [
                    append ders select decode 'pkix read file 'binary
                ][
                    log-error ["Failed to import certificate:" file]
                ]
            ]
            port/state/certificates: encode-certificate-entries ders
            ;?? port/state/certificates

            if key: select config 'private-key [
                if file? key [try [key: load key]]
                either handle? key [
                    port/state/private-key: key
                ][  log-error ["Failed to import private key:" key] ]
            ]
        ]
        conn/parent: port
        conn/awake: :TLS-server-awake
    ]
    either open? conn [
        TLS-init-context    conn/extra
        TLS-init-connection conn/extra
    ][
        open conn
    ]
    port
]

do-TLS-close: func [
    ;; Cleans up and closes all state and ports associated with a TLS connection.
    port [port!] /local ctx parent
][
    log-debug "CLOSE"
    unless ctx: port/extra [
        ;; listening (server) port
        if all [object? port/state port? port/state/TCP-port][
            close port/state/TCP-port
        ]
        return port
    ]
    parent: port/parent
    log-debug "Closing port/extra/tcp-port"
    close ctx/tcp-port
    if port? ctx/encrypt-port [ close ctx/encrypt-port ]
    if port? ctx/decrypt-port [ close ctx/decrypt-port ]
    ctx/encrypt-port: none
    ctx/decrypt-port: none
    ctx/tcp-port/awake: none
    ctx/tcp-port: none
    ctx/tls-port: none
    port/extra: none
    log-more "Port closed"
    if parent [
        insert system/ports/system make event! [type: 'close port: parent]
    ]
    port
]

TLS-tcp-port: func [
    ;; Returns the underlying TCP port of a TLS port (connection or listening server port).
    port [port!]
][
    any [
        all [port/extra port/extra/tcp-port]
        all [object? port/state port/state/TCP-port]
    ]
]

do-TLS-read: func [
    ;; Handles a read event for a TLS port, triggering record receive from the underlying TCP port.
    port [port!] /local ctx
][
    log-debug "READ"
    ctx: port/extra
    either ctx/unread? [
        ;; data were already received (with client's FINISHED), so just report them
        ctx/unread?: false
        port/data: ctx/port-data
        dispatch-event 'read port
    ][
        read ctx/tcp-port
    ]
    port
]

do-TLS-pick: func [
    ;; Returns the next accepted client connection of a TLS server port (like `first` on a TCP server).
    port [port!]
    index
][
    all [
        object? port/state
        block? port/state/accepted
        take port/state/accepted
    ]
]

do-TLS-write: func [
    ;; Handles a write event for a TLS port, triggering record send to the underlying TCP port.
    port  [port!]
    value [any-string! binary!]
     /local ctx
][
    log-debug "WRITE"
    ;?? value
    ctx: port/extra
    ;? ctx
    if ctx/protocol = 'APPLICATION [
        binary/init ctx/out none ;resets the output buffer
        ;; The record size limit (16KiB) is in bytes, not in chars!
        unless binary? value [value: to binary! value]
        while [not tail? value][
            prepare-application-data ctx copy/part :value 16384
            value: skip value 16384
        ]
        do-TCP-write ctx
        return port
    ]
]

do-TCP-write: func[
    ;; Writes bytes to the TCP port associated with a TLS connection.
    ctx [object!]
][
    log-debug ["Writing bytes:" length? ctx/out/buffer]
    ;?? ctx/out/buffer
    clear ctx/port-data
    write ctx/tcp-port ctx/out/buffer
    binary/init ctx/out none ;resets the output buffer
    ctx/reading?: true
]

prepare-application-data: func [
    ;; Prepares and sends an application_data record (encrypted if appropriate) through the TLS protocol.
    ctx [object!]
    message [binary! string!]
][
    ;log-debug "application-data"
    log-more ["W[" ctx/seq-write "] application data:" length? message "bytes"]
    ;prin "unencrypted: " ?? message
    ;? ctx/TLS13?
    either ctx/TLS13? [
        prepare-wrapped-record ctx to binary! message 23
    ][  ;; TLS1.2
        message: encrypt-tls-record ctx to binary! message
        ;prin "encrypted: " ?? message
        with ctx [
            binary/write out [
                UI8       23        ; protocol type (23=Application)
                UI16      :legacy-version  ; protocol version
                UI16BYTES :message 
            ]
            ;; (seq-write is incremented in encrypt-tls-record)
        ]
    ]
]

prepare-alert-close-notify: func [
    ;; Prepares a close_notify alert message to signal orderly TLS shutdown to the peer.
    ctx [object!]
    /local message
][
    ;@@ Not used yet! It should be replaced with ALERT-notify with CLOSE as possible type
    log-more "alert-close-notify"
    message: #{0100} ;= close_notify (level: warning)
    either ctx/TLS13? [
        ;; TLS1.3: real content type (21=Alert) is encrypted with the data
        prepare-wrapped-record ctx message 21
    ][
        ;; TLS1.2: content type is part of the MAC
        message: encrypt-tls-record/type ctx message 21
        with ctx [
            binary/write out [
                UI8       21               ; protocol type (21=Alert)
                UI16      :legacy-version  ; protocol version
                UI16BYTES :message
            ]
        ]
    ]
]


handshake-finished: func [
    ;; Marks handshake completion and dispatches connection success to the parent port/scheme.
    ctx [object!]
][
    log-----
    log-info "Handshake finished"
    ctx/handshake?: false
    dispatch-event 'connect ctx/TLS-port
]

tls-config: func [
    spec
][
    foreach [key value] spec [
        switch :key [
            groups
            supported-groups
            [
                if block? :value [
                    clear supported-elliptic-curves
                    clear supported-groups
                    foreach curve :value [
                        ;; Collect only groups, which are available.
                        if group-available? curve [
                            append supported-groups curve
                            binary/write tail supported-elliptic-curves [UI16BE :*EllipticCurves/:curve]
                        ]
                    ]
                ] ;TODO: report error?
            ]

            verbose
            verbosity
            [
                tls-verbosity :value
            ]

            verify
            verify-certificates
            [
                ;; How to handle failed certificate checks: log, error or none
                verify-certificates: switch/default :value [
                    log [quote log]
                    none false off #(none) #(false) [none]
                ][  quote error ]
            ]
        ]
    ]
]


;- Scheme registration
sys/make-scheme [
    name:  'tls
    title: "TLS protocol v1.3"
    spec:  make system/standard/port-spec-net [
        supported-groups: [
        ;;  groups in the prefered order!
            X25519MLKEM768 ;0#11EC Hybrid post-quantum (ML-KEM-768 + X25519), TLS1.3 only.
            curve25519 ;0#001D Very strong security with high performance.
            curve448   ;0#001E Stronger security than curve25519, but slower.
            secp521r1  ;0#0019 Very high security but slower than curve25519.
            secp384r1  ;0#0018 Good security and performance balance.
            secp256r1  ;0#0017 Widely supported and fast. Basis for most elliptic curve cryptography today.
            bp512r1    ;0#001C Strong security, less common support.
            bp384r1    ;0#001B Similar to secp384r1 but less widely supported.
            bp256r1    ;0#001A Lower security profile, used in niche cases.
            secp256k1  ;0#0016 Medium security, great for specific use cases.
            secp224r1  ;0#0015 Lower security, generally discouraged.
            secp224k1  ;0#0014 Even less common, shorter keys, limited TLS use.
        ;   secp192r1  ;0#0013 Weak security by today’s standards, usually deprecated.
        ]
    ]
    actor: reduce/no-set [
        read:    :do-TLS-read
        write:   :do-TLS-write
        open:    :do-TLS-open
        close:   :do-TLS-close
        pick:    :do-TLS-pick
        query:   func [port [port!] field /mode /local tcp][all [tcp: TLS-tcp-port port  query tcp :field]]
        open?:   func [port [port!] /local tcp][did all [tcp: TLS-tcp-port port  open? tcp]]
        copy:    func [port [port!]][if port/data [copy port/data]]
        length?: func [port [port!]][either port/data [length? port/data][0]]
    ]
    set-verbose: :tls-verbosity
    config: :tls-config

]
