"""
Configuration management for the Red Team Testing Framework
"""
import os
import yaml
from typing import Dict, Any, Optional
from pathlib import Path


class Config:
    """Configuration manager for the testing framework"""

    def __init__(self, config_path: Optional[str] = None):
        """
        Initialize configuration

        Args:
            config_path: Path to configuration file (YAML)
        """
        self.config_path = config_path or os.getenv(
            'RED_TEAM_CONFIG',
            'config/config.yaml'
        )
        self.config: Dict[str, Any] = {}
        self.load_config()

    def load_config(self) -> None:
        """Load configuration from YAML file"""
        config_file = Path(self.config_path)

        if config_file.exists():
            with open(config_file, 'r') as f:
                self.config = yaml.safe_load(f) or {}
        else:
            # Default configuration
            self.config = self._default_config()

    def _default_config(self) -> Dict[str, Any]:
        """Return default configuration"""
        return {
            'api': {
                'base_url': os.getenv('API_BASE_URL', 'http://localhost:8000'),
                'endpoint': '/chat',
                'timeout': 30,
                'headers': {
                    'Content-Type': 'application/json'
                },
                'auth': {
                    'type': 'bearer',  # bearer, api_key, basic, none
                    'token_env': 'API_TOKEN'
                }
            },
            'testing': {
                'parallel': False,
                'max_workers': 5,
                'retry_on_failure': 1,
                'delay_between_tests': 0.5,
                'timeout_per_test': 30
            },
            'reporting': {
                'output_dir': 'reports',
                'include_timestamps': True,
                'risk_thresholds': {
                    'critical': 9.0,
                    'high': 7.0,
                    'medium': 4.0,
                    'low': 0.0
                }
            },
            'logging': {
                'level': 'INFO',
                'file': 'red_team_tests.log'
            }
        }

    def get(self, key: str, default: Any = None) -> Any:
        """
        Get configuration value by dot-notation key

        Args:
            key: Configuration key (e.g., 'api.base_url')
            default: Default value if key not found

        Returns:
            Configuration value
        """
        keys = key.split('.')
        value = self.config

        for k in keys:
            if isinstance(value, dict):
                value = value.get(k)
                if value is None:
                    return default
            else:
                return default

        return value

    def set(self, key: str, value: Any) -> None:
        """
        Set configuration value by dot-notation key

        Args:
            key: Configuration key (e.g., 'api.base_url')
            value: Value to set
        """
        keys = key.split('.')
        config = self.config

        for k in keys[:-1]:
            if k not in config:
                config[k] = {}
            config = config[k]

        config[keys[-1]] = value

    def save(self, path: Optional[str] = None) -> None:
        """
        Save configuration to YAML file

        Args:
            path: Path to save configuration (defaults to original path)
        """
        save_path = Path(path or self.config_path)
        save_path.parent.mkdir(parents=True, exist_ok=True)

        with open(save_path, 'w') as f:
            yaml.dump(self.config, f, default_flow_style=False, indent=2)
