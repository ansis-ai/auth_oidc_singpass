#!/usr/bin/env python3
import json, sys
from jwcrypto.jwk import JWK

# read public PEM from stdin or first arg
pub = sys.stdin.read() if len(sys.argv) == 1 else open(sys.argv[1]).read()

jwk = JWK.from_pem(pub.encode())
jwk_dict = jwk.export_public(as_dict=True)

# force the values Singpass requires
jwk_dict.update({
    "use": "sig",
    "alg": "ES256",
    "kid": "my-singpass-key-1",   # <-- stable identifier, match what you put in Odoo
})

jwks = {"keys": [jwk_dict]}
print(json.dumps(jwks, indent=2))