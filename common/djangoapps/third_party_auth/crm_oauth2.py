"""
CRM OAuth2 Backend for OpenEDX SSO Integration

This backend allows users to authenticate via the CRM OAuth2 Provider.
"""
from social_core.backends.oauth import BaseOAuth2
from django.utils.functional import cached_property


class CRMOAuth2(BaseOAuth2):
    """
    Custom OAuth2 backend for CRM SSO Provider integration.
    
    Inherits from social_core.backends.oauth.BaseOAuth2 and implements
    the necessary methods to connect to the CRM OAuth2 server.
    """
    name = "crm-oauth2"
    REDIRECT_STATE = False
    ACCESS_TOKEN_METHOD = 'POST'
    DEFAULT_SCOPE = ['openid', 'profile', 'email']
    ID_KEY = "sub"
    
    # Extra data to store from the user info response
    EXTRA_DATA = [
        ('sub', 'sub'),
        ('username', 'username'),
        ('email', 'email'),
        ('email_verified', 'email_verified'),
        ('name', 'name'),
        ('first_name', 'first_name'),
        ('last_name', 'last_name'),
        ('role', 'role'),
    ]

    def authorization_url(self):
        """Return the authorization URL from config."""
        return self.get_config().get_setting('auth_url')

    def access_token_url(self):
        """Return the access token URL from config."""
        return self.get_config().get_setting('token_url')

    def user_data(self, access_token, *args, **kwargs):
        """
        Fetch user data from the CRM userinfo endpoint.
        
        Args:
            access_token: The OAuth2 access token
            
        Returns:
            dict: User data from the CRM server
        """
        url = self.get_config().get_setting('user_info_url')
        headers = {"Authorization": f"Bearer {access_token}"}
        return self.get_json(url, headers=headers)

    def get_user_details(self, response):
        """
        Extract user details from the CRM response.
        
        Args:
            response: The response from user_data()
            
        Returns:
            dict: Normalized user details for OpenEDX
        """
        fullname = response.get("name", "")
        first_name = response.get("first_name", "")
        last_name = response.get("last_name", "")
        
        # If we don't have first/last name, try to split fullname
        if not first_name and not last_name and fullname:
            parts = fullname.split(" ", 1)
            first_name = parts[0]
            last_name = parts[1] if len(parts) > 1 else ""
        
        return {
            "fullname": fullname,
            "email": response.get("email"),
            "username": response.get("username"),
            "first_name": first_name,
            "last_name": last_name,
        }

    def get_user_id(self, details, response):
        """
        Get the unique user ID from the CRM response.
        
        Args:
            details: User details dict
            response: Raw response from user_data()
            
        Returns:
            str: Unique user identifier (sub)
        """
        return response.get(self.ID_KEY)

    def get_config(self):
        """Get the OAuth2ProviderConfig for this backend."""
        return self._crm_config

    @cached_property
    def _crm_config(self):
        """
        Cached property to load the OAuth2ProviderConfig.
        
        Returns:
            OAuth2ProviderConfig: The configuration for this backend
        """
        from .models import OAuth2ProviderConfig
        return OAuth2ProviderConfig.current(self.name)

