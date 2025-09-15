/**
 * Secure API Key Loader - Safely loads API keys from multiple sources
 * Prevents accidental key exposure and provides validation
 */

import fs from 'fs-extra';
import path from 'path';
import { logger } from './logger.js';

export class ApiKeyLoader {
  constructor() {
    this.keys = new Map();
    this.sources = [
      'API-KEYS-SECURE.md',
      '.env.local',
      '.env'
    ];
    this.loaded = false;
  }

  /**
   * Load API keys from secure sources
   */
  async loadKeys() {
    if (this.loaded) return this.keys;

    logger.info('🔐 Loading API keys from secure sources...');

    // Try each source in priority order
    for (const source of this.sources) {
      try {
        const sourcePath = path.join(process.cwd(), source);
        
        if (await fs.pathExists(sourcePath)) {
          await this.loadFromSource(sourcePath, source);
        }
      } catch (error) {
        logger.debug(`Could not load from ${source}:`, error.message);
      }
    }

    // Load from environment variables (highest priority)
    this.loadFromEnvironment();

    this.loaded = true;
    this.logLoadedKeys();
    
    return this.keys;
  }

  /**
   * Load keys from specific source file
   */
  async loadFromSource(filePath, source) {
    const content = await fs.readFile(filePath, 'utf-8');
    
    if (source.endsWith('.md')) {
      this.parseMarkdownKeys(content);
    } else if (source.startsWith('.env')) {
      this.parseEnvKeys(content);
    }
  }

  /**
   * Parse API keys from markdown format (API-KEYS-SECURE.md)
   */
  parseMarkdownKeys(content) {
    const lines = content.split('\n');
    let inCodeBlock = false;

    for (const line of lines) {
      const trimmed = line.trim();
      
      // Track code blocks
      if (trimmed.startsWith('```')) {
        inCodeBlock = !inCodeBlock;
        continue;
      }

      // Parse key=value pairs in code blocks
      if (inCodeBlock && trimmed.includes('=') && !trimmed.startsWith('#')) {
        const [key, ...valueParts] = trimmed.split('=');
        const value = valueParts.join('=');
        
        if (key && value && !value.includes('your_') && !value.includes('_here')) {
          this.keys.set(key.trim(), value.trim());
          logger.debug(`Loaded key from markdown: ${key.trim()}`);
        }
      }
    }
  }

  /**
   * Parse API keys from .env format
   */
  parseEnvKeys(content) {
    const lines = content.split('\n');

    for (const line of lines) {
      const trimmed = line.trim();
      
      if (trimmed && !trimmed.startsWith('#') && trimmed.includes('=')) {
        const [key, ...valueParts] = trimmed.split('=');
        const value = valueParts.join('=').replace(/"/g, '');
        
        if (key && value) {
          this.keys.set(key.trim(), value.trim());
          logger.debug(`Loaded key from env: ${key.trim()}`);
        }
      }
    }
  }

  /**
   * Load keys from environment variables (highest priority)
   */
  loadFromEnvironment() {
    const apiKeyPatterns = [
      'VIRUSTOTAL_',
      'SHODAN_',
      'OTX_',
      'HYBRID_',
      'URLVOID_',
      'XFORCE_',
      'HIBP_',
      'GITHUB_TOKEN',
      'SPIDERFOOT_'
    ];

    for (const [envKey, envValue] of Object.entries(process.env)) {
      const isApiKey = apiKeyPatterns.some(pattern => envKey.startsWith(pattern));
      
      if (isApiKey && envValue) {
        this.keys.set(envKey, envValue);
        logger.debug(`Loaded key from environment: ${envKey}`);
      }
    }
  }

  /**
   * Get specific API key
   */
  getKey(keyName) {
    return this.keys.get(keyName);
  }

  /**
   * Check if API key exists and is valid format
   */
  hasValidKey(keyName) {
    const key = this.keys.get(keyName);
    return key && key.length > 10 && !key.includes('your_') && !key.includes('_here');
  }

  /**
   * Get headers for specific API
   */
  getApiHeaders(apiName) {
    const headers = {};
    
    switch (apiName.toLowerCase()) {
      case 'virustotal':
        if (this.hasValidKey('VIRUSTOTAL_API_KEY')) {
          headers['x-apikey'] = this.getKey('VIRUSTOTAL_API_KEY');
        } else if (this.hasValidKey('VIRUSTOTAL_ENTERPRISE_KEY')) {
          headers['x-apikey'] = this.getKey('VIRUSTOTAL_ENTERPRISE_KEY');
        }
        break;
        
      case 'shodan':
        if (this.hasValidKey('SHODAN_API_KEY')) {
          headers['key'] = this.getKey('SHODAN_API_KEY');
        }
        break;
        
      case 'otx':
      case 'alienvault':
        if (this.hasValidKey('OTX_API_KEY')) {
          headers['X-OTX-API-KEY'] = this.getKey('OTX_API_KEY');
        }
        break;
        
      case 'hybrid':
      case 'hybrid-analysis':
        if (this.hasValidKey('HYBRID_ANALYSIS_API_KEY')) {
          headers['api-key'] = this.getKey('HYBRID_ANALYSIS_API_KEY');
        }
        break;
        
      case 'urlvoid':
        if (this.hasValidKey('URLVOID_API_KEY')) {
          headers['Authorization'] = `Bearer ${this.getKey('URLVOID_API_KEY')}`;
        }
        break;
        
      case 'xforce':
        if (this.hasValidKey('XFORCE_API_KEY') && this.hasValidKey('XFORCE_PASSWORD')) {
          const auth = Buffer.from(`${this.getKey('XFORCE_API_KEY')}:${this.getKey('XFORCE_PASSWORD')}`).toString('base64');
          headers['Authorization'] = `Basic ${auth}`;
        }
        break;
        
      case 'hibp':
        if (this.hasValidKey('HIBP_API_KEY')) {
          headers['hibp-api-key'] = this.getKey('HIBP_API_KEY');
        }
        break;
    }
    
    return headers;
  }

  /**
   * Build URL with API key for GET-based APIs
   */
  buildApiUrl(baseUrl, apiName, params = {}) {
    const url = new URL(baseUrl);
    
    switch (apiName.toLowerCase()) {
      case 'shodan':
        if (this.hasValidKey('SHODAN_API_KEY')) {
          url.searchParams.set('key', this.getKey('SHODAN_API_KEY'));
        }
        break;
    }
    
    // Add additional parameters
    for (const [key, value] of Object.entries(params)) {
      url.searchParams.set(key, value);
    }
    
    return url.toString();
  }

  /**
   * Test API key validity
   */
  async testApiKey(apiName) {
    const testEndpoints = {
      'virustotal': 'https://www.virustotal.com/api/v3/files/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
      'shodan': 'https://api.shodan.io/api-info',
      'otx': 'https://otx.alienvault.com/api/v1/user/me',
      'hybrid': 'https://www.hybrid-analysis.com/api/v2/overview',
      'urlvoid': 'https://api.urlvoid.com/v1/'
    };
    
    const endpoint = testEndpoints[apiName.toLowerCase()];
    if (!endpoint) {
      return { valid: false, error: 'Unknown API' };
    }
    
    try {
      const headers = {
        'User-Agent': 'Dolon-Threat-Intelligence/1.0',
        ...this.getApiHeaders(apiName)
      };
      
      const url = this.buildApiUrl(endpoint, apiName);
      
      const response = await fetch(url, { 
        method: 'GET',
        headers,
        timeout: 10000
      });
      
      if (response.status === 200 || response.status === 204) {
        return { valid: true, status: response.status };
      } else if (response.status === 401 || response.status === 403) {
        return { valid: false, error: 'Invalid API key', status: response.status };
      } else {
        return { valid: false, error: `HTTP ${response.status}`, status: response.status };
      }
      
    } catch (error) {
      return { valid: false, error: error.message };
    }
  }

  /**
   * Get statistics about loaded keys
   */
  getStatistics() {
    const stats = {
      totalKeys: this.keys.size,
      validKeys: 0,
      apis: {}
    };
    
    const apiPatterns = {
      'VirusTotal': ['VIRUSTOTAL_'],
      'Shodan': ['SHODAN_'],
      'OTX': ['OTX_'],
      'Hybrid Analysis': ['HYBRID_'],
      'URLVoid': ['URLVOID_'],
      'X-Force': ['XFORCE_'],
      'HIBP': ['HIBP_'],
      'GitHub': ['GITHUB_TOKEN'],
      'SpiderFoot': ['SPIDERFOOT_']
    };
    
    for (const [apiName, patterns] of Object.entries(apiPatterns)) {
      const hasKeys = patterns.some(pattern => 
        Array.from(this.keys.keys()).some(key => key.startsWith(pattern))
      );
      stats.apis[apiName] = hasKeys ? 'Available' : 'Missing';
      if (hasKeys) stats.validKeys++;
    }
    
    return stats;
  }

  /**
   * Log loaded keys (safely, without exposing values)
   */
  logLoadedKeys() {
    const stats = this.getStatistics();
    
    logger.info(`🔐 API Key Summary: ${stats.validKeys}/${Object.keys(stats.apis).length} APIs configured`);
    
    for (const [api, status] of Object.entries(stats.apis)) {
      const emoji = status === 'Available' ? '✅' : '❌';
      logger.info(`   ${emoji} ${api}: ${status}`);
    }
    
    if (stats.validKeys === 0) {
      logger.warn('⚠️  No API keys found. Add keys to API-KEYS-SECURE.md for enhanced data collection');
    }
  }
}

export default ApiKeyLoader;