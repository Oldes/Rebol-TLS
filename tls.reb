Rebol [
    Title:  "TLS Protocol"
    File:   %tls.reb
    Name:    tls
    Type:    module
    options: [delay]
    Author: "Oldes"
    License: MIT ;= SPDX-License-Identifier
    Home:    https://github.com/Oldes/Rebol-TLS
    Version: 0.15.2
    Date:    30-Dec-2026
    Needs:   3.22.21 ;; Changes in cryptography!
]
try [do "_: #(none)"] ;; backward compatibility
#include %tls-context.reb
#include %tls-constants.reb
#include %tls-utils.reb
#include %tls-crypto.reb
#include %tls-certificate.reb
#include %tls-protocol.reb
#include %tls-client.reb
#include %tls12-client.reb
#include %tls-server.reb
#include %tls-scheme.reb
#include %tls-cipher-suites.reb