Rebol [
    title: "TLS Server Implementation"
    file:  %tls-server.reb
    license: 'MIT ;= SPDX-License-Identifier
]

TLS-server-awake: func [
    ;; Handles initial server socket events such as a new incoming connection and sets up client socket state.
    event [event!]
    /local port info serv
][
    log-more ["AWAKE Server:^[[1m" event/type]
    ;; Determine action based on TCP port event type
    switch event/type [
        accept [
            ;; New TCP connection accepted
            port: first serv: event/port  ;; 'serv' is the server listener port; extract client port
            ;; Obtain client connection details
            info: query port [remote-ip remote-port]
            ;; Initialize a new TLS context for this client
            port/extra: new-TLS-context [
                tcp-port:    port                   ;; Underlying TCP port
                listen-port: serv/parent            ;; Listening TLS port
                server?:     true                   ;; Mark context as server side
                state:      'CLIENT_HELLO           ;; Start handshake expecting ClientHello
                version:     serv/extra/version     ;; Record negotiated TLS version
            ]
            ;; TLS port, which is given to the application, when the handshake is finished
            port/extra/tls-port: make port! [scheme: 'tls]
            port/extra/tls-port/extra: port/extra
            port/extra/tls-port/spec/title: "TLS Server's client"
            port/extra/tls-port/spec/ref: rejoin [tls:// info/remote-ip #":" info/remote-port]
            ;; Update port metadata for identification
            port/spec/title: "TLS Server's client"
            port/spec/ref: rejoin [tcp:// info/remote-ip #":" info/remote-port]
            ;; Set the event handler for this client port
            port/awake: :TLS-server-client-awake
            ;; Begin reading from the new client port to start handshake
            read port
        ]
    ]
    false  ;; Return false to indicate no further action for this event
]


TLS-server-client-awake: function [
    ;; Processes client socket events for server-side connections, handling record reading, writing, and dispatching.
    event [event!]
][
    TCP-port: event/port
    ;? TCP-port
    ctx: TCP-port/extra
    log-debug ["Server's client awake event:" event/type "state:" ctx/state ctx/server?]
    switch event/type [
        read [
            error: try [
                complete?: TLS-read-data ctx TCP-port/data
                if ctx/critical-error [ cause-TLS-error ctx/critical-error ]
                log-debug ["==============Read complete?" complete? "state:" ctx/state]
                either complete? [
                    switch ctx/state [
                        CLIENT_HELLO [
                            prepare-server-hello ctx
                            unless ctx/hello-retry-request [
                                TLS-key-expansion ctx
                                prepare-change-cipher-spec ctx
                                prepare-server-encrypted-extensions ctx
                                prepare-server-certificate ctx
                                either ctx/TLS13? [
                                    prepare-server-handshake-finish ctx
                                ][
                                    prepare-server-hello-done ctx
                                ]
                            ]
                            write TCP-port head ctx/out/buffer
                        ]
                        FINISHED [
                            ctx/cipher-spec-set: 2 
                            log-more "FINISHED"
                            change-state ctx 'APPLICATION
                            log-more "Start reading real data..."
                            read TCP-port
                        ]
                        APPLICATION [
                            either ctx/handshake? [
                                ;; Handshake is finished, report the new connection to the application
                                ctx/handshake?: false
                                ;; application data may be received together with client's FINISHED
                                ctx/unread?: not empty? ctx/port-data
                                append ctx/listen-port/state/accepted ctx/tls-port
                                dispatch-event 'accept ctx/listen-port
                            ][
                                ;; Report real application data to the application
                                ctx/tls-port/data: ctx/port-data
                                dispatch-event 'read ctx/tls-port
                            ]
                        ]
                    ]
                ][
                    read TCP-port
                ]
                return false
            ]
            ; on error:
            if ctx [ log-error ctx/error: error ]
            close-server-client ctx
            return true
        ]
        wrote [
            either ctx/handshake? [
                read TCP-port
            ][
                dispatch-event 'wrote ctx/tls-port
            ]
            return false
        ]
        close [
            close-server-client ctx
            return true
        ]
    ]
    false
]

close-server-client: func [
    ;; Closes the connection, or lets the application close it, if already accepted.
    ctx [object!]
][
    either ctx/handshake? [
        do-TLS-close ctx/tls-port
    ][
        dispatch-event 'close ctx/tls-port
    ]
]

prepare-server-hello: function [
    ;- At this point we received (and parsed) new clients CLIENT_HELLO.
    ;; Purpose of this function is to prepare server's reply which is later sent to client.
    ctx [object!]
][
    change-state ctx 'SERVER_HELLO
    with ctx [
        ;?? extensions
        key_share: none
        if all [
            block? extensions/supported_versions
            block? extensions/key_share
            find extensions/supported_versions 0#0304 ;; TLS1.3
        ][
            log-info "Using TLS v1.3"
            version: 0#0304
            TLS13?: true

            ;- TLS1.3 - key_share
            key_share: make binary! 32
            ;; first group in the server's preference order, for which the client sent a share
            curve: none
            foreach group supported-groups [
                if find extensions/key_share group [curve: group break]
            ]
            either curve [
                share: select extensions/key_share curve ;= [group share ...]
                either curve = 'X25519MLKEM768 [
                    ;; client's share is the ML-KEM public key + X25519 public key
                    if any [
                        1216 <> length? share
                        error? enc: try [mlkem copy/part share 1184]
                    ][
                        log-error "Invalid X25519MLKEM768 key_share!"
                        cause-TLS-error 'Illegal_parameter
                    ]
                    dh-key:     ecdh/init none 'curve25519
                    pub-key:    join enc/ciphertext ecdh/public dh-key
                    pre-secret: join enc/shared ecdh/secret dh-key skip share 1184
                ][
                    dh-key:     ecdh/init none curve
                    pub-key:    ecdh/public dh-key
                    pre-secret: ecdh/secret dh-key share
                ]
                log-more ["Key share group^[[1m" curve "^[[22mdata (pre-secret):" pre-secret]
                curve:  *EllipticCurves/:curve ;; convert to integer
                binary/write key_share [
                    UI16      :curve
                    UI16BYTES :pub-key
                ]
                ctx/hello-retry-request: none
            ][
                change-state ctx 'SERVER_HELLO_RETRY
                hello-retry-request: true
                ;; first group in the server's preference order, which the client supports too
                ecdh-group: all [
                    block? extensions/supported_groups
                    curve: first intersect supported-groups extensions/supported_groups
                    *EllipticCurves/:curve
                ]
                unless ecdh-group [
                    cause-TLS-error 'Insufficient_security ;@@ or other?
                ]
                log-info ["Server requests HelloRetry with elliptic group:" ecdh-group]
                ;; Transcript hash -> https://datatracker.ietf.org/doc/html/rfc8446#section-4.4.1
                ;; Replace CLIENT_HELLO message with a special synthetic handshake message of handshake type
                ;; "message_hash" containing Hash(ClientHello1)
                hash: checksum context-messages/2 hash-type
                binary/write clear context-messages/2 [
                    UI8 254 ;=message_hash
                    UI16 0
                    UI8BYTES :hash
                ]
                binary/write key_share [
                    UI16      :ecdh-group
                ]
            ]
        ]

        binary/init out none ;reset output buffer


        ;?? session-id
        ;?? extensions
        server-extensions: make binary! 16 ;; must be a fresh binary per call
        either TLS13? [
            ;; TLS1.3 ServerHello may contain only supported_versions, key_share and pre_shared_key
            ;; https://datatracker.ietf.org/doc/html/rfc8446#section-4.1.3
            append server-extensions #{002B 0002 0304}
            if key_share [
                encode-extension server-extensions 51 key_share 
            ]
        ][
            if find extensions 'supported_point_formats [
                append server-extensions #{000B000403000102}
            ]
            if find extensions 'renegotiation_info [
                append server-extensions #{FF01000100}
            ]
        ]
        ;?? server-extensions



        binary/write out [
         pos-start:
            UI8       22        ; protocol type (22=Handshake)
            UI16      0#0301    ; protocol version (minimal supported)
         pos-record-len:
            UI16      0         ; will be set later
         pos-record:
            ;server-hello message:
            UI8       2         ; protocol message type (2=ServerHello)
         pos-message-len:
            UI24      0         ; will be set later
            UI16      0#0303    ; prefered version by server
        ]
        binary/write out either/only hello-retry-request [
            :HRR-magic
        ][
            UNIXTIME-NOW RANDOM-BYTES 28  ; random struct
        ]
        binary/write out [
            UI8BYTES  :session-id
            UI16      :cipher-suite
            UI8       0         ;no compression
            UI16BYTES :server-extensions
         pos-end:
        ]
        locale-random: copy/part (at out/buffer 12) 32
        log-more ["W[" ctx/seq-write "] SRandom:^[[32m" locale-random]
        log-more ["W[" ctx/seq-write "] Session:^[[32m" session-id]
        
        ;; fill the missing lengths
        binary/write out compose [
            AT :pos-record-len  UI16 (length-record:  pos-end - pos-record)
            AT :pos-message-len UI24 (length-message: length-record - 4)
            AT :pos-end
        ]
        ;; and count record's hash
        TLS-update-messages-hash/part ctx (at head out/buffer :pos-record) :length-record ;@@ remove /part
        log-more [
            "W[" ctx/seq-write "] Bytes:" pos-end - pos-start "=>"
            "record:"     length-record
            "message:"    length-message
        ]
    ]
]

prepare-server-certificate: function [
    ;; Prepares the server’s TLS certificate message, and if required, CertificateVerify and/or ServerKeyExchange.
    ctx [object!]
][
    change-state ctx 'CERTIFICATE
    with ctx [
        ; certificates are stored in the server (tpc's parent) settings
        certificates: listen-port/state/certificates
        length: 4 + length? certificates
        record: clear #{}
        binary/write record [
            UI8       11       ; Handshake Type (11 = Certificate)
            UI24      :length  ; Handshake Length
            UI8       0        ; Certificate Request Context Length (0 for server)
            UI24BYTES :certificates
        ]
        encode-handshake-record ctx record
        ;=======================================

        ;; Server Cerfificate Verify...
        if TLS13? [
            change-state ctx 'CERTIFICATE_VERIFY
            to-sign: rejoin [
                server-certificate-verify-context
                ;; Get hash of handshake messages (Client Hello .. Certificate)
                get-transcript-hash ctx 'CERTIFICATE
            ]
            signature: rsa/sign/pss listen-port/state/private-key :to-sign
            ;?? signature
            length: 4 + length? signature
            binary/write clear record [
                UI8       15       ; Handshake Type (11 = Certificate)
                UI24      :length
                UI16      0#0804   ; RSA-PSS-RSAE-SHA256 signature
                UI16BYTES :signature
            ]
            encode-handshake-record ctx record
        ]

        ;=======================================
        if find [ECDHE_RSA ECDHE_ECDSA DHE_RSA] key-method [
            ;; is emphemeral cipher
            change-state ctx 'SERVER_KEY_EXCHANGE
            binary/write clear record [
                UI8       12   ; Handshake Type (12 = ServerKeyExchange)
                UI24      0    ; Handshake Length (will be set later)
            ]

            switch key-method [
                ECDHE_RSA [
                    spec: listen-port/state
                    ;@@ TODO: make sure, that curve is supported by client!
                    curve: first spec/elliptic-curves
                    dh-key: ecdh/init none curve
                    pub-key: ecdh/public dh-key

                    ;log-more ["Server's ECDHE" curve "pub-key:^[[1m" mold pub-key]

                    curve: *EllipticCurves/:curve  ; converted to integer for writting
                    ;@@ TODO: detect sign-algorithm from the certificate!
                    sign-algorithm: *ClientCertificateType/rsa_sign
                    hash-method-int: *HashAlgorithm/:hash-method

                    binary/write message: clear #{} [
                        BYTES :remote-random
                        BYTES :locale-random
                     pos-msg:
                        UI8      3 ;= ECDHE_RSA
                        UI16     :curve
                        UI8BYTES :pub-key
                    ]
                    signature: rsa/sign/hash spec/private-key :message :hash-method
                    remove/part message (pos-msg - 1) ; removing random bytes
                    binary/write record [
                        BYTES     :message
                        UI8       :hash-method-int
                        UI8       :sign-algorithm
                        UI16BYTES :signature
                    ]
                ] 
            ]

            length: (length? record) - 4
            binary/write next record [UI24 :length]

            encode-handshake-record ctx record
        ]
    ]
]

prepare-server-hello-done: function [
    ;; Prepares a TLS ServerHelloDone handshake message marking handshake completion (pre-TLS 1.3).
    ctx [object!]
][
    change-state ctx 'SERVER_HELLO_DONE
    encode-handshake-record ctx #{0E000000}
]

prepare-server-encrypted-extensions: function [
    ;; Prepares EncryptedExtensions message in TLS 1.3 to communicate negotiation results to client.
    ctx [object!]
][
    change-state ctx 'ENCRYPTED_EXTENSIONS
    encode-handshake-record ctx #{080000020000}
]

prepare-server-handshake-finish: function [
    ;; Prepares and sends the server’s FINISHED handshake message, completing the handshake and switching keys.
    ctx [object!]
][
    change-state ctx 'FINISHED
    with ctx [
        ;?? context-messages
        finished-hash: get-transcript-hash ctx _
        ;; Derive Finished key from client traffic secret to verify server Finished
        finished-key: HKDF-Expand/label hash-type locale-hs-secret #{} mac-size "finished"
        ;; Derive Server Handshake Finished data
        verify-data: checksum/with finished-hash hash-type finished-key
        ;?? verify-data

        binary/write record: clear #{} [
            UI8       20       ; Handshake Type (20 = Finished)
            UI24BYTES :verify-data
        ]
        encode-handshake-record ctx record

        derive-application-traffic-secrets ctx
    ]
]


decode-client-hello: function [
    ;; Parses and processes the client’s ClientHello message, extracting cipher suites, extensions, and keys.
    ctx     [object!]
    message [binary!]
][
    binary/read message [
        client-version: UI16 ; max supported version by client
        ;client-hello message:
        remote-random: BYTES 32 ; random struct
        session-id:    UI8BYTES
        cipher-suites: UI16BYTES
        compressions:  UI8BYTES
        extensions:    UI16BYTES
    ]
    log-debug ["Client requests:" *Protocol-version/name :client-version]
    log-debug ["Client random: ^[[1m" remote-random]
    ctx/remote-random: remote-random
    ctx/session-id: session-id
    unless empty? session-id [
        ;@@ could be used for Session Resumption
        ;https://hpbn.co/transport-layer-security-tls/#tls-session-resumption
        log-debug ["Client session:" session-id]
    ]

    ;; Choose the first cipher suite (in the client's preference order), which is supported
    ;; and which can be used with TLS1.3 (TLS1.3 cipher suites are 0x13xx)
    client-cipher-suites: decode-list *Cipher-suite :cipher-suites _
    foreach cipher client-cipher-suites [
        if all [
            find suported-cipher-suites cipher
            0#1300 == (0#FF00 and *Cipher-suite/:cipher)
        ][
            ; store as an integer
            ctx/cipher-suite: *Cipher-suite/:cipher
            log-info ["Server choose cipher:" as-yellow ctx/cipher-suite]
            TLS-init-cipher-suite ctx
            break
        ]
    ]
    ; now we should have initialized cipher suites, return error, if not
    unless ctx/crypt-method [
        log-error "No supported cipher-suite!"
        cause-TLS-error 'Handshake_failure
    ]

    if #{00} <> compressions [
        log-error ["Client requests compression:" compressions]
        cause-TLS-error 'Unexpected_message
    ]
    ;? extensions
    ctx/extensions: decode-extensions ctx :extensions
    ;; The server side is implemented only for TLS1.3 (the TLS1.2 server path is not finished)
    unless all [
        block? ctx/extensions/supported_versions
        find ctx/extensions/supported_versions 0#0304
    ][
        log-error "Client does not support TLS1.3!"
        cause-TLS-error 'Protocol_version
    ]

    if all [
        block? ctx/extensions/supported_groups
        block? ctx/extensions/key_share
    ][
        foreach [group share] ctx/extensions/key_share [
            unless find ctx/extensions/supported_groups group [
                log-error ["Key_share type^[[22m" group "^[[1mthat is not listed in supported_groups!"]
                cause-TLS-error 'Illegal_parameter
            ]
        ]
    ]
    ;if groups: select ctx/extensions 'supported_groups [
    ;]
    ;'clear TCP-port/data
    ctx/reading?: false
]