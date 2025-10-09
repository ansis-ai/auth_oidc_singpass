# -*- coding: utf-8 -*-

from odoo import models, fields, api
from odoo.exceptions import ValidationError
import logging
import requests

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
                    provider.scope = ' '.join(sorted(scopes))
                else:
                    provider.scope = 'openid'
    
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
        """Retrieve user information from Singpass UserInfo endpoint."""
        # TODO: Implement Singpass UserInfo retrieval
        _logger.info('Retrieving Singpass user info for provider %s', self.name)
        return {}