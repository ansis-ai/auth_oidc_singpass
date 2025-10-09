# -*- coding: utf-8 -*-

from odoo import models, fields, api
from odoo.exceptions import AccessDenied, UserError, ValidationError
import logging
import json
from datetime import datetime

_logger = logging.getLogger(__name__)


class ResUsers(models.Model):
    """Extended User model with Singpass OIDC capabilities."""
    _inherit = 'res.users'
    
    # Singpass OIDC specific fields
    singpass_sub = fields.Char(
        string='Singpass Subject',
        help='Singpass OpenID Connect subject identifier',
        index=True
    )
    
    singpass_provider_id = fields.Many2one(
        'auth.oauth.provider',
        string='Singpass Provider',
        help='The Singpass provider used for authentication'
    )
    
    singpass_claims = fields.Text(
        string='Singpass Claims',
        help='JSON representation of Singpass claims received during authentication'
    )
    
    last_singpass_login = fields.Datetime(
        string='Last Singpass Login',
        help='Timestamp of the last successful Singpass authentication'
    )
    
    singpass_access_token_expiry = fields.Datetime(
        string='Singpass Access Token Expiry',
        help='Expiry time of the current Singpass access token'
    )

    # Computed profile details extracted from Singpass claims
    singpass_uinfin = fields.Char(
        string='Singpass UIN/FIN',
        help='Unique Identification Number / Foreign Identification Number from Singpass claims',
        compute='_compute_singpass_profile', store=True
    )

    singpass_full_name = fields.Char(
        string='Singpass Full Name',
        help='Full name derived from Singpass claims',
        compute='_compute_singpass_profile', store=True
    )

    singpass_birthdate = fields.Date(
        string='Singpass Birthdate',
        help='Birthdate parsed from Singpass claims',
        compute='_compute_singpass_profile', store=True
    )

    singpass_txn_id = fields.Char(
        string='Singpass Transaction ID',
        help='Transaction identifier (e.g., jti or tx_id) from Singpass token',
        compute='_compute_singpass_profile', store=True
    )

    @api.depends('singpass_claims')
    def _compute_singpass_profile(self):
        for user in self:
            uinfin = None
            full_name = None
            birthdate = None
            txn_id = None

            claims = {}
            if user.singpass_claims:
                try:
                    claims = json.loads(user.singpass_claims)
                except Exception:
                    claims = {}

            # UIN/FIN detection across common keys
            for key in ('uinfin', 'uinFin', 'nric', 'myinfo_uinfin', 'myinfo.nric', 'sp_uid', 'spuid'):
                if key in claims and claims.get(key):
                    uinfin = claims.get(key)
                    break

            # Name
            if claims.get('name'):
                full_name = claims.get('name')
            else:
                given = claims.get('given_name') or claims.get('first_name')
                family = claims.get('family_name') or claims.get('last_name')
                if given or family:
                    full_name = ('%s %s' % (given or '', family or '')).strip()
                else:
                    full_name = claims.get('display_name') or None

            # Birthdate
            bd_str = claims.get('birthdate') or claims.get('dob') or claims.get('date_of_birth')
            if isinstance(bd_str, str):
                try:
                    dt = datetime.fromisoformat(bd_str)
                    birthdate = dt.date()
                except Exception:
                    # try simple YYYY-MM-DD
                    try:
                        parts = bd_str.split('T')[0]
                        dt = datetime.strptime(parts, '%Y-%m-%d')
                        birthdate = dt.date()
                    except Exception:
                        birthdate = None

            # Transaction id / jwt id
            for key in ('jti', 'tx_id', 'txn', 'transaction_id', 'evtId'):
                if key in claims and claims.get(key):
                    txn_id = claims.get(key)
                    break

            user.singpass_uinfin = uinfin
            user.singpass_full_name = full_name
            user.singpass_birthdate = birthdate
            user.singpass_txn_id = txn_id

    @api.model
    def _auth_oauth_signin(self, provider, validation, params):
        # provider is int: browse when you need fields
        provider_rec = self.env['auth.oauth.provider'].browse(provider)
        try:
            is_singpass = False
            # Choose your detection: name contains Singpass, or endpoints contain singpass.gov.sg
            if provider_rec.exists():
                name = (provider_rec.name or '').lower()
                is_singpass = ('singpass' in name
                               or 'singpass.gov.sg' in (provider_rec.validation_endpoint or '')
                               or 'singpass.gov.sg' in (provider_rec.token_endpoint or ''))
            if is_singpass:
                return self._auth_singpass_signin(provider, provider_rec, validation, params)
            # Not Singpass → default OAuth
            return super()._auth_oauth_signin(provider, validation, params)
        except Exception as e:
            _logger.error("OAuth signin failed: %s", e, exc_info=True)
            raise AccessDenied()

    @api.model
    def _auth_singpass_signin(self, provider_id, provider_rec, validation, params):
        try:
            # Use the normalized subject set by base _auth_oauth_validate
            oauth_uid = validation.get('user_id') or validation.get('sub')
            if not oauth_uid:
                raise AccessDenied('Missing Singpass subject identity')

            # Fetch UserInfo (MyInfo) with access token and merge with ID token claims
            access_token = params.get('access_token')
            combined_claims = dict(validation or {})
            try:
                if access_token and provider_rec:
                    userinfo = provider_rec._get_user_info_from_singpass(access_token)
                    if isinstance(userinfo, dict):
                        combined_claims.update({k: v for k, v in userinfo.items() if v not in (None, '')})
            except Exception:
                _logger.debug('Failed to merge Singpass userinfo into claims')

            # Do not persist on env.user; defer until we match/create the correct user

            # Search mapping with provider_id (int)
            user = self.search(
                [('oauth_uid', '=', oauth_uid), ('oauth_provider_id', '=', provider_id)],
                limit=1
            )
            if user:
                # Keep access token in sync
                if access_token:
                    user.write({'oauth_access_token': access_token})
                # update last login
                user.write({'last_singpass_login': fields.Datetime.now(), 'singpass_provider_id': provider_id})
                # Persist merged claims on the matched user
                try:
                    if combined_claims:
                        user.write({'singpass_claims': json.dumps(combined_claims)})
                except Exception:
                    _logger.debug('Unable to persist singpass_claims on matched user')
                # Optionally update user basic fields from merged claims
                try:
                    self._update_user_from_singpass_claims(user, combined_claims)
                except Exception:
                    _logger.debug('Skipping user field updates from claims')
                return user.login

            # Respect context flag to not auto-create
            if self.env.context.get('no_user_creation'):
                return None

            # Create user directly when allowed, without relying on signup token
            if provider_rec and getattr(provider_rec, 'auto_create_users', True):
                # Prepare base values similar to _generate_signup_values
                portal_group = self.env.ref('base.group_portal', raise_if_not_found=False)
                values = {
                    'name': combined_claims.get('name') or combined_claims.get('given_name') or combined_claims.get('email') or oauth_uid,
                    'login': combined_claims.get('email') or oauth_uid,
                    'email': combined_claims.get('email') or None,
                    'oauth_provider_id': provider_id,
                    'oauth_uid': oauth_uid,
                    'active': True,
                }
                # Assign only portal group at creation to ensure single user type
                if portal_group:
                    values['groups_id'] = [(6, 0, [portal_group.id])]
                # Create user record
                created = self.create(values)
                # Link provider specifics
                created.write({'singpass_provider_id': provider_id, 'last_singpass_login': fields.Datetime.now()})
                if access_token:
                    created.write({'oauth_access_token': access_token})
                # Persist merged claims on created user
                try:
                    if combined_claims:
                        created.write({'singpass_claims': json.dumps(combined_claims)})
                except Exception:
                    _logger.debug('Unable to persist singpass_claims on created user')
                # Apply custom mapping and partner updates
                try:
                    self._update_user_from_singpass_claims(created, combined_claims)
                except Exception:
                    _logger.debug('Skipping field sync for newly created user')
                # Ensure portal access and avoid mixed user types (internal + portal)
                portal_group = self.env.ref('base.group_portal', raise_if_not_found=False)
                if portal_group:
                    # Replace groups entirely with portal to prevent ValidationError
                    created.sudo().write({'groups_id': [(6, 0, [portal_group.id])]})
                    _logger.info('Assigned portal-only group to new Singpass user %s', created.login)
                return created.login
            else:
                # Fallback to original signup-based creation when auto create disabled
                values = self._generate_signup_values(provider_id, combined_claims, params)
                state = json.loads(params.get('state', '{}'))
                token = state.get('t')  # signup token
                login, _ = self.signup(values, token)
                created = self.search([('login', '=', login)], limit=1)
                if created:
                    created.write({'singpass_provider_id': provider_id, 'last_singpass_login': fields.Datetime.now()})
                    if access_token:
                        created.write({'oauth_access_token': access_token})
                    try:
                        if combined_claims:
                            created.write({'singpass_claims': json.dumps(combined_claims)})
                    except Exception:
                        _logger.debug('Unable to persist singpass_claims on created user')
                    try:
                        self._update_user_from_singpass_claims(created, combined_claims)
                    except Exception:
                        _logger.debug('Skipping field sync for newly created user')
                    # Assign only portal group to avoid dual user types
                    portal_group = self.env.ref('base.group_portal', raise_if_not_found=False)
                    if portal_group:
                        created.sudo().write({'groups_id': [(6, 0, [portal_group.id])]})
                        _logger.info('Assigned portal-only group to signup-created Singpass user %s', created.login)
                return login
        except Exception as e:
            _logger.error("Singpass authentication failed: %s", e, exc_info=True)
            raise AccessDenied()
    
    @api.model
    def _get_or_create_singpass_user(self, provider, validation, params):
        """Get existing user or create new one based on Singpass claims."""
        # Try to find user by Singpass subject
        singpass_sub = validation.get('sub')
        if singpass_sub:
            user = self.search([
                ('singpass_sub', '=', singpass_sub),
                ('singpass_provider_id', '=', provider.id)
            ], limit=1)
            if user:
                _logger.info('Found existing Singpass user: %s', user.login)
                return user
        
        # Try to find user by email
        email = validation.get('email')
        if email:
            user = self.search([('login', '=', email)], limit=1)
            if user:
                # Link existing user to Singpass provider
                user.write({
                    'singpass_sub': singpass_sub,
                    'singpass_provider_id': provider.id
                })
                _logger.info('Linked existing user %s to Singpass', user.login)
                return user
        
        # Create new user if auto-creation is enabled
        if provider.auto_create_users:
            _logger.info('Creating new Singpass user with claims: %s', validation)
            return self._create_singpass_user(provider, validation)
        
        _logger.error('User not found and auto-creation is disabled for provider %s', provider.name)
        raise UserError('User not found and auto-creation is disabled')
    
    @api.model
    def _create_singpass_user(self, provider, validation):
        """Create a new user from Singpass claims."""
        email = validation.get('email')
        if not email:
            raise UserError('Email is required to create a new user')
        
        user_vals = {
            'login': email,
            'email': email,
            'name': validation.get('name', email),
            'singpass_sub': validation.get('sub'),
            'singpass_provider_id': provider.id,
            'active': True,
        }
        
        # Apply custom user mapping with dot-path support
        if provider.singpass_user_mapping:
            try:
                mapping_config = json.loads(provider.singpass_user_mapping)
                for odoo_field, claim_path in mapping_config.items():
                    value = self._get_claim_path_value(validation, claim_path)
                    if value not in (None, ''):
                        user_vals[odoo_field] = value
            except (json.JSONDecodeError, KeyError) as e:
                _logger.warning('Invalid user mapping configuration: %s', str(e))
        
        user = self.create(user_vals)
        
        # Give them portal rights (mandatory or login fails)
        portal_group = self.env.ref('base.group_portal', raise_if_not_found=False)
        if portal_group:
            user.sudo().write({'groups_id': [(6, 0, [portal_group.id])]})
            _logger.info('Verified portal-only group on created Singpass user %s', user.login)
        
        _logger.info('Created new Singpass user: %s', user.login)
        return user
    
    def _update_user_from_singpass_claims(self, user, validation):
        """Update user information from Singpass claims."""
        update_vals = {}
        
        # Update basic fields if they exist in claims
        if 'name' in validation and validation['name'] != user.name:
            update_vals['name'] = validation['name']
        
        if 'email' in validation and validation['email'] != user.email:
            update_vals['email'] = validation['email']
        
        if update_vals:
            user.write(update_vals)
            _logger.info('Updated user %s with Singpass claims', user.login)

        # Apply mapping for nested partner fields if configured
        provider = user.singpass_provider_id
        if provider and provider.singpass_user_mapping:
            try:
                mapping_config = json.loads(provider.singpass_user_mapping)
                partner_updates = {}
                for odoo_field, claim_path in mapping_config.items():
                    if odoo_field.startswith('partner_id.'):
                        field_name = odoo_field.split('.', 1)[1]
                        value = self._get_claim_path_value(validation, claim_path)
                        if value not in (None, ''):
                            partner_updates[field_name] = value
                if partner_updates and user.partner_id:
                    user.partner_id.write(partner_updates)
                    _logger.info('Updated partner fields for user %s from Singpass claims', user.login)
            except Exception as e:
                _logger.debug('Partner field mapping failed: %s', e)

    @api.model
    def _get_claim_path_value(self, claims, path):
        """Resolve a dotted path in claims, supporting `.value` extraction in nested dicts.

        Examples:
        - 'regadd.street' → claims['regadd']['street']['value'] if present
        - 'mobileno.nbr' → claims['mobileno']['nbr']
        - 'email' → claims['email']
        """
        try:
            if not isinstance(claims, dict) or not path:
                return None
            parts = str(path).split('.')
            cur = claims
            for p in parts:
                if isinstance(cur, dict) and p in cur:
                    cur = cur[p]
                else:
                    return None
            # Unwrap {'value': x}
            if isinstance(cur, dict) and 'value' in cur:
                return cur.get('value')
            return cur
        except Exception:
            return None
    
    # Avoid overriding core _check_credentials; rely on auth_oidc handling.
