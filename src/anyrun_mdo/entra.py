"""Client credentials requests for Microsoft APIs."""

import os
import re


def client_credentials(session, tenant, scope):
    if not re.fullmatch(r'[a-fA-F0-9-]{36}', tenant):
        raise ValueError('AzureTenantID must be the tenant GUID')
    client = os.environ.get('AzureClientID', '')
    secret = os.environ.get('AzureClientSecret', '')
    if not client or not secret:
        raise ValueError('AzureClientID and AzureClientSecret are required')
    return session.post(
        f'https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token',
        data={
            'grant_type': 'client_credentials',
            'client_id': client,
            'client_secret': secret,
            'scope': scope,
        },
        timeout=(5, 15),
        allow_redirects=False,
    )
