# Singpass OIDC Authentication Module

This Odoo module provides OpenID Connect (OIDC) authentication integration with Singapore's Singpass digital identity platform, enabling secure user authentication and provisioning.

## Features

- **Singpass Integration**: Native support for Singpass OIDC authentication
- **Enhanced User Model**: Stores Singpass claims and authentication metadata
- **Flexible User Provisioning**: Configurable user mapping from Singpass claims
- **Security Integration**: Proper access control and record rules
- **Multi-Environment Support**: Test, Sandbox, and Production configurations
- **Admin Interface**: Easy management through Odoo's web interface

## Module Structure

```
auth_oidc_singpass/
├── __init__.py
├── __manifest__.py
├── README.md
├── models/
│   ├── __init__.py
│   ├── auth_oidc_singpass_provider.py
│   └── res_users.py
├── views/
│   └── auth_oidc_singpass_views.xml
├── security/
│   └── ir.model.access.csv
└── data/
    └── auth_oidc_singpass_data.xml
```

## Dependencies

- `base` (Odoo core)
- `auth_oauth` (Odoo core)
- `auth_oidc` (OCA module)

## Installation

1. Ensure the `auth_oidc` module from OCA is available in your addons path
2. Install this module through the Odoo Apps interface or via command line
3. Configure your Singpass providers in Settings > OAuth/OIDC Configuration

## Configuration

### Singpass Provider Setup

1. Navigate to **Settings > OAuth/OIDC Configuration > OAuth Providers**
2. Create a new Singpass provider or edit an existing one
3. Configure the basic OAuth settings (Client ID, Client Secret, endpoints)
4. Enable Singpass OIDC configuration
5. Configure Singpass-specific settings:
   - Discovery URL
   - Issuer
   - JWKS URI (inherited from auth_oidc module)
   - UserInfo Endpoint (uses data_endpoint from auth_oauth module)
   - Scopes (uses scope field from auth_oauth module)

### Singpass OIDC Configuration

For Singpass providers, use the appropriate discovery URL based on environment:

- **Singpass Test**: `https://test.api.myinfo.gov.sg/.well-known/openid_configuration`
- **Singpass Sandbox**: `https://sandbox.api.myinfo.gov.sg/.well-known/openid_configuration`
- **Singpass Production**: `https://api.myinfo.gov.sg/.well-known/openid_configuration`

### User Mapping

Configure how Singpass claims map to Odoo user fields using JSON format:

```json
{
  "name": "name",
  "email": "email",
  "phone": "mobileno",
  "partner_id.street": "regadd.unit.value"
}
```

## Models

### AuthOIDCSingpassProvider

Extends `auth.oauth.provider` with Singpass-specific fields:

- `is_singpass_enabled`: Enable Singpass features
- `singpass_discovery_url`: Singpass OIDC discovery endpoint
- `singpass_issuer`: Token issuer identifier
- `singpass_user_mapping`: JSON mapping configuration
- `auto_create_users`: Automatic user creation flag

**Inherited Fields Used:**
- `scope`: OAuth scopes (from auth_oauth module)
- `data_endpoint`: UserInfo endpoint (from auth_oauth module)
- `validation_endpoint`: Token validation endpoint (from auth_oidc module)

### ResUsers

Extends `res.users` with Singpass fields:

- `singpass_sub`: Singpass subject identifier (NRIC/FIN)
- `singpass_provider_id`: Associated Singpass provider
- `singpass_claims`: Stored Singpass claims from MyInfo
- `last_singpass_login`: Last Singpass authentication timestamp
- `singpass_access_token_expiry`: Token expiry time

## Security

The module includes proper access control lists (ACLs) for:

- Singpass provider management (admin access)
- User Singpass information (user and admin access)
- Compliance with Singpass security requirements

## Singpass Integration Notes

- Supports Singpass MyInfo API for user data retrieval
- Implements proper JWT token validation
- Handles NRIC/FIN as unique user identifiers
- Follows Singapore government digital identity standards

## Development Notes

This module has been refactored to leverage standard OAuth/OIDC fields from parent modules, reducing code duplication and improving maintainability. The module now uses:

- Standard `scope` field instead of custom `singpass_scopes`
- Standard `data_endpoint` instead of custom `singpass_userinfo_endpoint`
- Inherited validation endpoints from the auth_oidc module

Future enhancements may include:

- Complete Singpass token validation implementation
- Enhanced user synchronization with MyInfo
- Support for additional Singpass features (logout, session management)
- Integration with Odoo's session management
- Advanced Singpass claim processing and transformation

## License

LGPL-3