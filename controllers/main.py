"""Controller intentionally minimal; use default auth_oidc flow and routes.

Singpass providers leverage `auth_oidc`/`auth_oauth` standard endpoints.
Configure the redirect URI in Singpass to `/auth_oauth/signin`.
"""

import logging

_logger = logging.getLogger(__name__)
