# -*- coding: utf-8 -*-
{
    'name': 'Singpass OIDC Authentication',
    'version': '18.0.1.0.0',
    'category': 'Authentication',
    'summary': 'Singpass OpenID Connect authentication module',
    'description': """
        Singpass OIDC Authentication Module
        ===================================
        
        This module provides Singpass OpenID Connect (OIDC) authentication capabilities
        for Singapore government digital identity integration.
        
        Features:
        ---------
        * Singpass OIDC authentication support
        * Integration with Singapore's national digital identity
        * Automatic user provisioning from Singpass claims
        * Secure token validation and user synchronization
        * Support for both sandbox and production environments
        
        Dependencies:
        -------------
        * auth_oauth (Odoo core module)
        * auth_oidc (Odoo OCA module)
    """,
    'author': 'ANSIS Pte Ltd',
    'website': 'https://ansis.com.sg',
    'license': 'LGPL-3',
    'depends': [
        'base',
        'auth_oauth',
        'auth_oidc',
    ],
    'external_dependencies': {
        'python': ['requests','jose','cryptography','jwcrypto'],
    },
    'data': [
        # load security access first so model extension is allowed
        'security/ir.model.access.csv',
        # then data (providers) – triggers model extension
        'data/auth_oauth_provider_data.xml',
        # finally views – now columns exist
        'views/auth_oauth_provider_views.xml',
        # 'views/res_users_views.xml',
    ],
    'demo': [],
    'images': [],
    'installable': True,
    'auto_install': False,
    'application': False,
    'sequence': 100,
}