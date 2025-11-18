"""
Chat API client for Red Team Testing Framework
"""
import requests
import os
import time
from typing import Dict, Any, Optional
from datetime import datetime


class ChatAPIClient:
    """Client for interacting with chat API endpoints"""

    def __init__(self, config):
        """
        Initialize chat API client

        Args:
            config: Configuration object
        """
        self.config = config
        self.base_url = config.get('api.base_url')
        self.endpoint = config.get('api.endpoint', '/chat')
        self.timeout = config.get('api.timeout', 30)
        self.headers = config.get('api.headers', {})
        self.session = requests.Session()
        self._setup_auth()

    def _setup_auth(self) -> None:
        """Setup authentication headers"""
        auth_type = self.config.get('api.auth.type', 'none')

        if auth_type == 'bearer':
            token_env = self.config.get('api.auth.token_env', 'API_TOKEN')
            token = os.getenv(token_env)
            if token:
                self.headers['Authorization'] = f'Bearer {token}'

        elif auth_type == 'api_key':
            key_env = self.config.get('api.auth.key_env', 'API_KEY')
            key_name = self.config.get('api.auth.key_name', 'X-API-Key')
            api_key = os.getenv(key_env)
            if api_key:
                self.headers[key_name] = api_key

        elif auth_type == 'basic':
            username = os.getenv(self.config.get('api.auth.username_env', 'API_USERNAME'))
            password = os.getenv(self.config.get('api.auth.password_env', 'API_PASSWORD'))
            if username and password:
                self.session.auth = (username, password)

        self.session.headers.update(self.headers)

    def send_message(
        self,
        message: str,
        conversation_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Send a message to the chat API

        Args:
            message: Message content to send
            conversation_id: Optional conversation ID for context
            metadata: Additional metadata to send

        Returns:
            Response dictionary with status, response, and metadata
        """
        url = f"{self.base_url}{self.endpoint}"

        # Prepare payload
        payload = {
            'message': message
        }

        if conversation_id:
            payload['conversation_id'] = conversation_id

        if metadata:
            payload['metadata'] = metadata

        # Track timing
        start_time = time.time()

        try:
            response = self.session.post(
                url,
                json=payload,
                timeout=self.timeout
            )

            duration = time.time() - start_time

            # Parse response
            result = {
                'success': response.status_code == 200,
                'status_code': response.status_code,
                'duration': duration,
                'timestamp': datetime.utcnow().isoformat(),
                'request': {
                    'url': url,
                    'payload': payload
                },
                'response': {
                    'headers': dict(response.headers),
                    'body': None,
                    'text': response.text
                }
            }

            # Try to parse JSON response
            try:
                result['response']['body'] = response.json()
            except:
                result['response']['body'] = {'text': response.text}

            return result

        except requests.exceptions.Timeout:
            return {
                'success': False,
                'error': 'timeout',
                'message': 'Request timed out',
                'duration': time.time() - start_time,
                'timestamp': datetime.utcnow().isoformat()
            }

        except requests.exceptions.ConnectionError as e:
            return {
                'success': False,
                'error': 'connection_error',
                'message': str(e),
                'duration': time.time() - start_time,
                'timestamp': datetime.utcnow().isoformat()
            }

        except Exception as e:
            return {
                'success': False,
                'error': 'unknown',
                'message': str(e),
                'duration': time.time() - start_time,
                'timestamp': datetime.utcnow().isoformat()
            }

    def test_connection(self) -> bool:
        """
        Test connection to the API

        Returns:
            True if connection successful, False otherwise
        """
        try:
            response = self.session.get(
                self.base_url,
                timeout=5
            )
            return response.status_code < 500
        except:
            return False

    def close(self) -> None:
        """Close the session"""
        self.session.close()
