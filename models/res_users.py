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

            # Persist raw claims for UI display
            if validation:
                # store only selected claims to text for visibility
                try:
                    self.env.user.write({'singpass_claims': json.dumps(validation)})
                except Exception:
                    _logger.debug('Unable to persist singpass_claims for current user')

            # Search mapping with provider_id (int)
            user = self.search(
                [('oauth_uid', '=', oauth_uid), ('oauth_provider_id', '=', provider_id)],
                limit=1
            )
            if user:
                # Keep access token in sync
                token = params.get('access_token')
                if token:
                    user.write({'oauth_access_token': token})
                # update last login
                user.write({'last_singpass_login': fields.Datetime.now(), 'singpass_provider_id': provider_id})
                return user.login

            # Respect context flag to not auto-create
            if self.env.context.get('no_user_creation'):
                return None

            # Reuse base auth_oauth user values
            values = self._generate_signup_values(provider_id, validation, params)

            state = json.loads(params.get('state', '{}'))
            token = state.get('t')  # signup token
            login, _ = self.signup(values, token)
            # set provider and last login for newly created current user record
            created = self.search([('login', '=', login)], limit=1)
            if created:
                created.write({'singpass_provider_id': provider_id, 'last_singpass_login': fields.Datetime.now()})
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
        
        # Apply custom user mapping if configured
        if provider.singpass_user_mapping:
            try:
                mapping_config = json.loads(provider.singpass_user_mapping)
                for odoo_field, singpass_claim in mapping_config.items():
                    if singpass_claim in validation:
                        user_vals[odoo_field] = validation[singpass_claim]
            except (json.JSONDecodeError, KeyError) as e:
                _logger.warning('Invalid user mapping configuration: %s', str(e))
        
        user = self.create(user_vals)
        
        # Give them portal rights (mandatory or login fails)
        portal_group = self.env.ref('base.group_portal', raise_if_not_found=False)
        if portal_group:
            user.sudo().groups_id = [(4, portal_group.id)]
        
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
    
    # Avoid overriding core _check_credentials; rely on auth_oidc handling.
