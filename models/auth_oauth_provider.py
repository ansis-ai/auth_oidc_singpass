# -*- coding: utf-8 -*-

from odoo import models, fields, api
from odoo.exceptions import ValidationError
import logging
import requests
from urllib.parse import urlparse

_logger = logging.getLogger(__name__)


class AuthOIDCSingpassProvider(models.Model):
    """Singpass OIDC Provider model with Singpass-specific capabilities."""
    _inherit = 'auth.oauth.provider'
    
    # Singpass OIDC specific fields
    is_singpass_enabled = fields.Boolean(
        string='Enable Singpass OIDC',
        default=False,
        help='Enable Singpass OpenID Connect authentication'
    )
    
    singpass_discovery_url = fields.Char(
        string='Singpass Discovery URL',
        help='Singpass OpenID Connect discovery endpoint URL'
    )
    
    singpass_issuer = fields.Char(
        string='Singpass Issuer',
        help='The issuer identifier for Singpass OIDC provider'
    )
    
    # Note: jwks_uri field is inherited from auth_oidc module
    
    # Note: data_endpoint field is inherited from auth_oauth module (serves as UserInfo endpoint)
    
    # Note: scope field is inherited from auth_oauth module
    
    singpass_user_mapping = fields.Text(
        string='Singpass User Mapping',
        help='JSON configuration for mapping Singpass claims to Odoo user fields',
        default='{}'
    )
    
    auto_create_users = fields.Boolean(
        string='Auto Create Users',
        default=True,
        help='Automatically create users if they do not exist in Odoo'
    )

    @api.onchange('singpass_discovery_url')
    def _onchange_singpass_discovery_url(self):
        """Fetch OIDC discovery document and autofill endpoints.

        When the Singpass discovery URL is set, populate the provider with
        standard OpenID Connect endpoints and defaults for Authorization Code flow.
        """
        for provider in self:
            if provider.singpass_discovery_url:
                try:
                    resp = requests.get(provider.singpass_discovery_url, timeout=10)
                    resp.raise_for_status()
                    data = resp.json()
                except Exception as e:
                    _logger.warning('Failed to fetch Singpass discovery: %s', e)
                    continue

                # Populate endpoints and issuer from discovery
                provider.singpass_issuer = data.get('issuer') or provider.singpass_issuer
                provider.auth_endpoint = data.get('authorization_endpoint') or provider.auth_endpoint
                # Fields from auth_oidc
                if hasattr(provider, 'token_endpoint'):
                    provider.token_endpoint = data.get('token_endpoint') or provider.token_endpoint
                if hasattr(provider, 'jwks_uri'):
                    provider.jwks_uri = data.get('jwks_uri') or provider.jwks_uri
                # Base auth_oauth userinfo endpoint
                provider.data_endpoint = data.get('userinfo_endpoint') or provider.data_endpoint

                # Ensure proper flow and scope for OIDC Authorization Code
                if hasattr(provider, 'flow'):
                    provider.flow = 'id_token_code'
                if provider.scope:
                    scopes = set(provider.scope.split())
                    scopes.add('openid')
                    # Append optional scopes if supported by discovery
                    try:
                        supported = set((data.get('scopes_supported') or []))
                        if 'profile' in supported:
                            scopes.add('profile')
                        if 'email' in supported:
                            scopes.add('email')
                    except Exception:
                        # Discovery may not list scopes; keep mandatory only
                        pass
                    provider.scope = ' '.join(sorted(scopes))
                else:
                    # Default to openid; try to include profile email if discovery allows
                    base_scopes = {'openid'}
                    try:
                        supported = set((data.get('scopes_supported') or []))
                        if 'profile' in supported:
                            base_scopes.add('profile')
                        if 'email' in supported:
                            base_scopes.add('email')
                    except Exception:
                        pass
                    provider.scope = ' '.join(sorted(base_scopes))
    
    @api.constrains('singpass_discovery_url', 'is_singpass_enabled')
    def _check_singpass_configuration(self):
        """Validate Singpass configuration when Singpass is enabled."""
        for provider in self:
            if provider.is_singpass_enabled and not provider.singpass_discovery_url:
                raise ValidationError(
                    'Singpass Discovery URL is required when Singpass is enabled.'
                )
            if provider.is_singpass_enabled:
                # Singpass supports only Authorization Code flow
                if hasattr(provider, 'flow') and provider.flow != 'id_token_code':
                    raise ValidationError(
                        'Singpass requires Authorization Code flow (id_token_code).'
                    )
                # Ensure 'openid' is in scope
                scopes = set((provider.scope or '').split())
                if 'openid' not in scopes:
                    raise ValidationError(
                        "Singpass requires 'openid' in the requested scope."
                    )
                # Endpoint consistency check: hosts for auth, token, userinfo should align
                hosts = []
                for ep in [provider.auth_endpoint, getattr(provider, 'token_endpoint', ''), provider.data_endpoint]:
                    if ep:
                        try:
                            hosts.append(urlparse(ep).netloc)
                        except Exception:
                            _logger.warning('Invalid endpoint URL configured: %s', ep)
                unique_hosts = {h for h in hosts if h}
                if len(unique_hosts) > 1:
                    _logger.warning('Singpass endpoints use multiple hosts: %s. Verify environment consistency.', sorted(unique_hosts))
                else:
                    _logger.info('Singpass endpoints are consistent: %s', sorted(unique_hosts))
    
    @api.model
    def _get_singpass_providers(self):
        """Get all Singpass-enabled providers."""
        return self.search([('is_singpass_enabled', '=', True)])
    
    def _validate_singpass_token(self, token):
        """Validate Singpass token (placeholder for future implementation)."""
        # TODO: Implement Singpass token validation logic
        _logger.info('Singpass token validation for provider %s', self.name)
        return True
    
    def _get_user_info_from_singpass(self, access_token):
        """Retrieve user information from Singpass UserInfo (MyInfo) endpoint.

        Uses the provider's `data_endpoint` as the UserInfo endpoint and the
        provided OAuth `access_token` for Bearer authentication, as per OIDC.

        Returns a dict of claims. On error, returns an empty dict.
        """
        self.ensure_one()
        userinfo_endpoint = (self.data_endpoint or '').strip()
        if not userinfo_endpoint:
            _logger.warning('No userinfo/data_endpoint configured for provider %s', self.name)
            return {}

        if not access_token:
            _logger.warning('Access token missing; cannot call userinfo for provider %s', self.name)
            return {}

        headers = {
            'Authorization': f'Bearer {access_token}',
            'Accept': 'application/json',
        }
        try:
            resp = requests.get(userinfo_endpoint, headers=headers, timeout=10)
            status = resp.status_code
            if status == 401:
                _logger.error(
                    'Singpass userinfo 401 Unauthorized. Endpoint: %s, scopes: %s, auth_method: %s, audience: %s',
                    userinfo_endpoint,
                    (self.scope or ''),
                    getattr(self, 'token_endpoint_auth_method', ''),
                    getattr(self, 'jwt_audience', ''),
                )
                _logger.debug('401 response headers: %s', dict(resp.headers))
                _logger.debug('401 response body: %s', resp.text)
                return {}
            if status >= 400:
                _logger.error('Singpass userinfo error %s: %s', status, resp.text)
                return {}
            data = resp.json()
        except Exception as e:
            _logger.error('Failed to retrieve Singpass userinfo: %s', e, exc_info=True)
            return {}

        # Normalize common MyInfo fields to flat claims for easier mapping
        claims = {}
        try:
            # Copy top-level simple keys
            for key in ('sub', 'name', 'email', 'given_name', 'family_name', 'birthdate', 'uinfin', 'uinFin', 'nric'):
                if key in data:
                    claims[key] = data.get(key)

            # MyInfo fields often structured as nested objects with value
            # e.g., { "mobileno": { "prefix": "+65", "nbr": "81234567" } }
            mobileno = data.get('mobileno') or {}
            if isinstance(mobileno, dict):
                prefix = mobileno.get('prefix') or ''
                nbr = mobileno.get('nbr') or ''
                claims['mobileno'] = f"{prefix} {nbr}".strip()

            # Residential address sample normalization
            regadd = data.get('regadd') or {}
            if isinstance(regadd, dict):
                # Many fields under regadd have .value
                def _val(x):
                    return x.get('value') if isinstance(x, dict) else x
                claims['regadd.block'] = _val(regadd.get('block'))
                claims['regadd.street'] = _val(regadd.get('street'))
                claims['regadd.unit'] = _val(regadd.get('unit'))
                claims['regadd.building'] = _val(regadd.get('building'))
                claims['regadd.postal'] = _val(regadd.get('postal'))

            # Date of birth may be under 'dob' with value
            dob = data.get('dob')
            if isinstance(dob, dict) and dob.get('value'):
                claims['dob'] = dob.get('value')
        except Exception:
            # If normalization fails, fall back to raw data
            return data if isinstance(data, dict) else {}

        # Merge raw data keys if not present in claims
        for k, v in (data.items() if isinstance(data, dict) else []):
            claims.setdefault(k, v)
        _logger.info('Retrieved Singpass userinfo claims for provider %s', self.name)
        return claims