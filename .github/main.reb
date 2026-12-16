Rebol [
	purpose: "Specification for the Rebol-TLS CI workflow"
]

name: "Rebol-TLS CI"
nest: %Rebol-TLS.nest
;host: 'rebol     ;-- no build step: the job installs Rebol instead of Siskin
on: [
	push [
		branches: [master]
	]
	pull_request [branches: [master]]
]
jobs: [
	windows []
	linux   []
	macos   [if-rule: manual]
]
steps: [
	build/plain  "Preprocess Rebol/TLS module" %prot-tls.reb
	test [%unit-tests.r3 %ci-test.r3]
]
