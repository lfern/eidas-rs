#!/usr/bin/env bash
# Creates a throwaway CA with a signing certificate, an OCSP responder and a TSA,
# then serves OCSP on 127.0.0.1:2562 and timestamps on 127.0.0.1:2563 until
# interrupted. Used to check B-LT against DSS (needs openssl and python3):
#
#   crates/dss-client/test-pki.sh /tmp/ades-pki
#   cargo run -p dss-client -- --no-trust sign-cades-lt \
#       /tmp/ades-pki/leaf.pem /tmp/ades-pki/leaf.key /tmp/ades-pki/issuer.pem
#
# A local TSA is needed because FreeTSA cannot reach B-LT: the certificate of its
# OCSP responder lacks id-pkix-ocsp-nocheck, so DSS asks for its revocation too.
set -euo pipefail

dir=${1:?usage: test-pki.sh <dir>}
port=2562
tsa_port=2563
mkdir -p "$dir"
cd "$dir"

if [[ ! -f issuer.pem ]]; then
    cat > pki.cnf <<EOF
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[leaf]
keyUsage = critical,digitalSignature,nonRepudiation
authorityInfoAccess = OCSP;URI:http://127.0.0.1:$port/
authorityKeyIdentifier = keyid
[tsa]
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping
authorityInfoAccess = OCSP;URI:http://127.0.0.1:$port/
authorityKeyIdentifier = keyid
[ts]
default_tsa = ts_config
[ts_config]
serial = tsa-serial
signer_digest = sha256
default_policy = 1.2.3.4
digests = sha256
ess_cert_id_alg = sha256
[ocsp]
keyUsage = critical,digitalSignature
extendedKeyUsage = OCSPSigning
noCheck = ignored
authorityKeyIdentifier = keyid
EOF
    openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out issuer.pem \
        -subj "/CN=ades-rs test CA" -days 3650 -config pki.cnf -extensions ca
    issue() { # name, common name, serial
        openssl req -new -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" \
            -subj "/CN=$2" -config pki.cnf
        openssl x509 -req -in "$1.csr" -CA issuer.pem -CAkey ca.key -set_serial "$3" \
            -days 3650 -extfile pki.cnf -extensions "$1" -out "$1.pem"
    }
    issue leaf "ades-rs test signer" 0x1001
    issue ocsp "ades-rs test OCSP" 0x1002
    issue tsa "ades-rs test TSA" 0x1003
    printf 'V\t491231235959Z\t\t1001\tunknown\t/CN=ades-rs test signer\n' > index.txt
    printf 'V\t491231235959Z\t\t1003\tunknown\t/CN=ades-rs test TSA\n' >> index.txt
    echo 01 > tsa-serial
fi

trap 'kill $(jobs -p) 2>/dev/null' EXIT

openssl ocsp -index index.txt -port "$port" -CA issuer.pem \
    -rsigner ocsp.pem -rkey ocsp.key &

python3 - "$tsa_port" <<'EOF' &
import http.server, subprocess, sys

class Tsa(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        query = self.rfile.read(int(self.headers["Content-Length"]))
        with open("query.tsq", "wb") as f:
            f.write(query)
        reply = subprocess.run(
            ["openssl", "ts", "-reply", "-config", "pki.cnf", "-section", "ts_config",
             "-queryfile", "query.tsq", "-signer", "tsa.pem", "-inkey", "tsa.key",
             "-chain", "issuer.pem"],
            check=True, stdout=subprocess.PIPE).stdout
        self.send_response(200)
        self.send_header("Content-Type", "application/timestamp-reply")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), Tsa).serve_forever()
EOF

wait
