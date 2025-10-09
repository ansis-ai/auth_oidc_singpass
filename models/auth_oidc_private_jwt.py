# -*- coding: utf-8 -*-

import logging
import time
import uuid

import requests

from odoo import models, fields, api
from odoo.exceptions import ValidationError, AccessDenied
from odoo.http import request

# For ID token decoding (existing logic)
try:
    from jose import jwt as jose_jwt
    from jose.exceptions import JWTError as JoseJWTError
except Exception:  # pragma: no cover
    jose_jwt = None
    class JoseJWTError(Exception):
        pass

# For private_key_jwt client assertion signing
try:
    from jwcrypto.jwt import JWT as JWJWT
    from jwcrypto.jwk import JWK as JWJWK
except Exception:  # pragma: no cover
    JWJWT = None
    JWJWK = None

_logger = logging.getLogger(__name__)


class AuthOauthProvider(models.Model):
    _inherit = "auth.oauth.provider"

    token_endpoint_auth_method = fields.Selection(
        [
            ("client_secret_basic", "client_secret_basic"),
            ("client_secret_post", "client_secret_post"),
            ("private_key_jwt", "private_key_jwt"),
        ],
        string="Token Endpoint Auth Method",
        default="private_key_jwt",
        help="Method to authenticate at token endpoint. Singpass requires private_key_jwt.",
    )

    jwt_signing_alg = fields.Selection(
        [
            ("ES256", "ES256 (recommended for Singpass)"),
            ("RS256", "RS256"),
        ],
        string="JWT Signing Algorithm",
        default="ES256",
    )
    jwt_private_key = fields.Text(
        string="Client Private Key (PEM)",
        help="PEM-encoded private key used to sign client assertion JWT for token exchange.",
    )
    jwt_kid = fields.Char(
        string="Client Key ID (kid)",
        help="Key identifier corresponding to the public key in your JWKS.",
    )
    jwt_issuer = fields.Char(
        string="Client Assertion Issuer",
        help="Issuer claim (iss) in client assertion, typically your Client ID.",
    )
    jwt_audience = fields.Char(
        string="Client Assertion Audience",
        help="Audience (aud) for client assertion, usually the token endpoint URL.",
    )

    @api.constrains("is_singpass_enabled", "flow", "scope", "token_endpoint_auth_method")
    def _check_singpass_private_key_jwt(self):
        for provider in self:
            if not provider.is_singpass_enabled:
                continue
            # Flow and scope enforcement handled elsewhere; enforce auth method and JWT fields
            if provider.token_endpoint_auth_method != "private_key_jwt":
                raise ValidationError(
                    "Singpass requires token endpoint auth method private_key_jwt."
                )
            missing = []
            if not provider.jwt_private_key:
                missing.append("jwt_private_key")
            if not provider.jwt_kid:
                missing.append("jwt_kid")
            if not provider.jwt_issuer:
                missing.append("jwt_issuer")
            if not provider.jwt_audience:
                missing.append("jwt_audience")
            if missing:
                raise ValidationError(
                    "Missing JWT configuration fields: %s" % ", ".join(missing)
                )

    # Allow ES256 verification of ID Tokens for Singpass
    def _decode_id_token(self, access_token, id_token, kid):
        keys = self._get_keys(kid)
        if len(keys) > 1 and kid is None:
            raise JoseJWTError(
                "OpenID Connect requires kid to be set if there is more"
                " than one key in the JWKS"
            )
        error = None
        for key in keys:
            try:
                values = jose_jwt.decode(
                    id_token,
                    key,
                    algorithms=["RS256", "ES256"],
                    audience=self.client_id,
                    access_token=access_token,
                )
                return values
            except Exception as e:
                error = e
        if error:
            raise error
        return {}


class ResUsers(models.Model):
    _inherit = "res.users"

    def _build_client_assertion(self, oauth_provider):
        """Build a client_assertion JWT for private_key_jwt using jwcrypto."""
        if not (JWJWT and JWJWK):
            _logger.error("jwcrypto not installed; cannot sign client_assertion")
            raise AccessDenied("JWT signing library missing")
        oauth_provider.ensure_one()
        alg = oauth_provider.jwt_signing_alg or "ES256"
        now = int(time.time())
        claims = {
            "iss": oauth_provider.jwt_issuer or oauth_provider.client_id,
            "sub": oauth_provider.client_id,
            "aud": oauth_provider.jwt_audience or oauth_provider.token_endpoint,
            "iat": now,
            "exp": now + 300,
            "jti": str(uuid.uuid4()),
        }
        header = {
            "alg": alg,
            "kid": oauth_provider.jwt_kid or "",
            "typ": "JWT",
        }
        try:
            # Load PEM-encoded private key
            jwk = JWJWK.from_pem((oauth_provider.jwt_private_key or "").encode("utf-8"))
            jwt_obj = JWJWT(header=header, claims=claims)
            jwt_obj.make_signed_token(jwk)
            assertion = jwt_obj.serialize(compact=True)
        except Exception as e:
            _logger.error("Failed to sign client_assertion: %s", e)
            raise AccessDenied("Failed to sign client assertion")
        return assertion

    def _auth_oauth_get_tokens_auth_code_flow(self, oauth_provider, params):
        """Support private_key_jwt token exchange when configured."""
        if getattr(oauth_provider, "token_endpoint_auth_method", "") != "private_key_jwt":
            return super()._auth_oauth_get_tokens_auth_code_flow(oauth_provider, params)

        code = params.get("code")
        if not code:
            _logger.error("Authorization code missing in params")
            raise AccessDenied("Missing authorization code")

        client_assertion = self._build_client_assertion(oauth_provider)
        _logger.info("Generated client_assertion JWT: %s", client_assertion)
        
        # Debug JWT claims for troubleshooting
        try:
            import json
            import base64
            parts = client_assertion.split('.')
            header = json.loads(base64.urlsafe_b64decode(parts[0] + '=='))
            payload = json.loads(base64.urlsafe_b64decode(parts[1] + '=='))
            _logger.info("JWT Header: %s", header)
            _logger.info("JWT Payload: %s", payload)
        except Exception as e:
            _logger.warning("Could not decode JWT for debugging: %s", e)

        # Get code_verifier from provider or params (PKCE)
        code_verifier = getattr(oauth_provider, 'code_verifier', None) or params.get('code_verifier')
        
        data = dict(
            grant_type="authorization_code",
            code=code,
            client_id=oauth_provider.client_id,
            redirect_uri=request.httprequest.url_root + "auth_oauth/signin",
            client_assertion_type=
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion=client_assertion,
        )
        
        # Add code_verifier only if available (PKCE)
        if code_verifier:
            data['code_verifier'] = code_verifier
            _logger.info("Using PKCE code_verifier in token exchange")
        else:
            _logger.warning("No code_verifier found - PKCE may not be properly configured")

        try:
            _logger.info("Sending token request to %s with data: %s", oauth_provider.token_endpoint, {k: v if k != 'client_assertion' else 'JWT...' for k, v in data.items()})
            response = requests.post(
                oauth_provider.token_endpoint,
                data=data,
                timeout=10,
            )
            _logger.info("Token response status: %s", response.status_code)
            if response.status_code != 200:
                _logger.error("Token exchange error response: %s", response.text)
            response.raise_for_status()
            response_json = response.json()
        except Exception as e:
            _logger.error("Token exchange failed: %s", e)
            if hasattr(e, 'response') and e.response is not None:
                _logger.error("Response content: %s", e.response.text)
            raise AccessDenied("Token exchange failed")

        return response_json.get("access_token"), response_json.get("id_token")