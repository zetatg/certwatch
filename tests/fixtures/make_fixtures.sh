#!/bin/sh
# Regenerates the TEST-ONLY certificates used by the tests (run from this folder), then
# run `python tests/make_parity.py`. leaf.key is a throwaway key for the local test server.
set -e
T=$(mktemp -d)
printf '[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n[leaf]\nbasicConstraints=CA:FALSE\nsubjectAltName=DNS:test.local,DNS:*.test.local,IP:127.0.0.1\n[weak]\nbasicConstraints=CA:FALSE\nsubjectAltName=DNS:weak.test.local\n' > $T/ext.cnf
openssl req -x509 -newkey rsa:2048 -nodes -keyout $T/root.key -out root.pem -days 3650 -subj "/C=KZ/O=certwatch test/CN=certwatch Test Root" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -newkey rsa:2048 -nodes -keyout $T/inter.key -out $T/inter.csr -subj "/C=KZ/O=certwatch test/CN=certwatch Test Intermediate"
openssl x509 -req -in $T/inter.csr -CA root.pem -CAkey $T/root.key -CAcreateserial -CAserial $T/s -out intermediate.pem -days 1825 -sha256 -extfile $T/ext.cnf -extensions ca
openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out $T/leaf.csr -subj "/CN=test.local"
openssl x509 -req -in $T/leaf.csr -CA intermediate.pem -CAkey $T/inter.key -CAcreateserial -CAserial $T/s -out leaf.pem -days 397 -sha256 -extfile $T/ext.cnf -extensions leaf
openssl x509 -req -in $T/leaf.csr -CA intermediate.pem -CAkey $T/inter.key -CAserial $T/s -out longleaf.pem -days 825 -sha256 -extfile $T/ext.cnf -extensions leaf
openssl req -newkey rsa:1024 -nodes -keyout $T/weak.key -out $T/weak.csr -subj "/CN=weak.test.local"
openssl x509 -req -in $T/weak.csr -CA intermediate.pem -CAkey $T/inter.key -CAserial $T/s -out weak.pem -days 90 -sha1 -extfile $T/ext.cnf -extensions weak
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $T/ec.key -out selfsigned-ec.pem -days 30 -subj "/O=Home Lab/CN=nas.home" -addext "subjectAltName=DNS:nas.home"
openssl req -x509 -newkey ed25519 -nodes -keyout $T/ed.key -out ed25519.pem -days 30 -subj "/CN=ed.test"
cat leaf.pem intermediate.pem > chain.pem
rm -rf $T
