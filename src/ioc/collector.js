import axios from 'axios';
import fs from 'fs-extra';
import path from 'path';
import crypto from 'crypto';
import { logger } from '../utils/logger.js';

export class IoCCollector {
  constructor(config) {
    this.config = config;
    this.iocDatabase = new Map();
    this.feedSources = new Map();
    this.lastUpdated = new Map();
  }

  async initialize() {
    await fs.ensureDir('data/iocs');
    await fs.ensureDir('data/iocs/feeds');
    await fs.ensureDir('data/iocs/exports');
    await this.loadIoCDatabase();
    await this.initializeFeedSources();
    logger.info('IoC collector initialized');
  }

  async initializeFeedSources() {
    const sources = {
      // Free/Open Source Feeds
      'abuse_ch_malware': {
        name: 'Abuse.ch MalwareBazaar',
        url: 'https://bazaar.abuse.ch/export/txt/sha256/recent/',
        type: 'csv',
        fields: ['sha256_hash'],
        interval: 3600000, // 1 hour
        enabled: true,
        reliability: 'high'
      },
      'abuse_ch_urlhaus': {
        name: 'Abuse.ch URLhaus',
        url: 'https://urlhaus.abuse.ch/downloads/csv_recent/',
        type: 'csv',
        fields: ['id', 'dateadded', 'url', 'url_status', 'last_online', 'threat', 'tags', 'urlhaus_link', 'reporter'],
        interval: 1800000, // 30 minutes
        enabled: true,
        reliability: 'high'
      },
      'abuse_ch_threatfox': {
        name: 'Abuse.ch ThreatFox',
        url: 'https://threatfox.abuse.ch/export/json/recent/',
        type: 'json',
        fields: ['ioc_value', 'ioc_type', 'malware_malpedia', 'confidence_level'],
        interval: 1800000,
        enabled: true,
        reliability: 'high'
      },
      'feodo_tracker': {
        name: 'Feodo Tracker C2s',
        url: 'https://feodotracker.abuse.ch/downloads/ipblocklist.json',
        type: 'json',
        fields: ['ip_address', 'port', 'malware', 'status'],
        interval: 3600000,
        enabled: true,
        reliability: 'high'
      },
      'bambenek_c2_domains': {
        name: 'Bambenek C2 Domains',
        url: 'https://faf.bambenekconsulting.com/feeds/dga-feed.txt',
        type: 'csv',
        fields: ['domain', 'description', 'date'],
        interval: 7200000, // 2 hours
        enabled: false,
        reliability: 'medium'
      },
      'bambenek_c2_ips': {
        name: 'Bambenek C2 IPs',
        url: 'https://faf.bambenekconsulting.com/feeds/c2-ipmasterlist-high.txt',
        type: 'csv',
        fields: ['ip', 'description', 'date'],
        interval: 7200000,
        enabled: false,
        reliability: 'medium'
      },
      'circl_osint': {
        name: 'CIRCL OSINT Feed',
        url: 'https://www.circl.lu/doc/misp/feed-osint/',
        type: 'misp',
        fields: ['*'],
        interval: 86400000, // 24 hours
        enabled: true,
        reliability: 'high'
      },
      // Government Sources
      'cisa_known_exploited': {
        name: 'CISA Known Exploited Vulnerabilities',
        url: 'https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv',
        type: 'csv',
        fields: ['cveID', 'vendorProject', 'product', 'vulnerabilityName'],
        interval: 86400000,
        enabled: true,
        reliability: 'high'
      }
    };

    for (const [key, source] of Object.entries(sources)) {
      this.feedSources.set(key, source);
    }
  }

  async collectAllFeeds() {
    logger.info('Starting comprehensive IoC collection from all feeds');
    
    const results = [];
    for (const [feedId, feedConfig] of this.feedSources) {
      if (feedConfig.enabled) {
        try {
          const lastUpdate = this.lastUpdated.get(feedId);
          const now = Date.now();
          
          if (!lastUpdate || (now - lastUpdate) >= feedConfig.interval) {
            logger.info(`Collecting IoCs from ${feedConfig.name}`);
            const iocs = await this.collectFromFeed(feedId, feedConfig);
            results.push({ feedId, count: iocs.length, status: 'success' });
            this.lastUpdated.set(feedId, now);
          }
        } catch (error) {
          logger.error(`Error collecting from ${feedConfig.name}:`, error);
          results.push({ feedId, error: error.message, status: 'error' });
        }
      }
    }
    
    await this.saveIoCDatabase();
    logger.info(`IoC collection completed. Processed ${results.length} feeds`);
    return results;
  }

  async collectFromFeed(feedId, feedConfig) {
    try {
      const response = await axios.get(feedConfig.url, { 
        timeout: 30000,
        headers: {
          'User-Agent': 'Dolon-ThreatIntel/1.0'
        }
      });

      let data;
      switch (feedConfig.type) {
        case 'json':
          data = this.parseJSONFeed(response.data, feedConfig);
          break;
        case 'csv':
          data = this.parseCSVFeed(response.data, feedConfig);
          break;
        case 'misp':
          data = this.parseMISPFeed(response.data, feedConfig);
          break;
        default:
          throw new Error(`Unsupported feed type: ${feedConfig.type}`);
      }

      return this.processIoCs(data, feedId, feedConfig);
    } catch (error) {
      logger.error(`Failed to collect from feed ${feedId}:`, error);
      throw error;
    }
  }

  parseJSONFeed(data, feedConfig) {
    if (Array.isArray(data)) {
      return data;
    } else if (data.data && Array.isArray(data.data)) {
      return data.data;
    } else if (typeof data === 'object') {
      return [data];
    }
    throw new Error('Invalid JSON feed format');
  }

  parseCSVFeed(data, feedConfig) {
    const lines = data.split('\n');
    const results = [];
    let headers = [];
    
    // Skip comment lines and get headers
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line || line.startsWith('#')) continue;
      
      if (headers.length === 0) {
        headers = line.split(',').map(h => h.trim().replace(/"/g, ''));
        continue;
      }
      
      const fields = line.split(',').map(f => f.trim().replace(/"/g, ''));
      if (fields.length >= 1) {
        const record = {};
        headers.forEach((header, index) => {
          record[header] = fields[index] || '';
        });
        results.push(record);
      }
    }
    
    // For simple hash lists (just single values per line)
    if (results.length === 0 && lines.length > 0) {
      lines.forEach(line => {
        const trimmed = line.trim();
        if (trimmed && !trimmed.startsWith('#') && trimmed.length >= 32) {
          results.push({ hash: trimmed });
        }
      });
    }
    
    return results;
  }

  parseMISPFeed(data, feedConfig) {
    // MISP feed parsing - would need full implementation
    logger.info('MISP feed parsing - placeholder implementation');
    return [];
  }

  processIoCs(rawData, feedId, feedConfig) {
    const processedIoCs = [];

    for (const item of rawData) {
      try {
        const iocs = this.extractIoCsFromItem(item, feedId, feedConfig);
        processedIoCs.push(...iocs);
      } catch (error) {
        logger.debug(`Error processing IoC item from ${feedId}:`, error);
      }
    }

    // Store in database
    for (const ioc of processedIoCs) {
      this.addIoC(ioc);
    }

    return processedIoCs;
  }

  extractIoCsFromItem(item, feedId, feedConfig) {
    const iocs = [];
    const timestamp = new Date().toISOString();

    // Extract different types of IoCs based on feed
    switch (feedId) {
      case 'abuse_ch_malware':
        if (item.hash && item.hash.length === 64) {
          iocs.push(this.createIoC('hash', item.hash, 'sha256', {
            source: feedConfig.name,
            confidence: feedConfig.reliability,
            timestamp
          }));
        }
        break;

      case 'abuse_ch_urlhaus':
        if (item.url) {
          iocs.push(this.createIoC('url', item.url, 'malicious_url', {
            threat: item.threat,
            tags: item.tags,
            status: item.url_status,
            date_added: item.dateadded,
            source: feedConfig.name,
            confidence: feedConfig.reliability,
            timestamp
          }));
        }
        // Extract domain from URL
        if (item.url) {
          try {
            const urlObj = new URL(item.url);
            const domain = urlObj.hostname;
            if (domain) {
              iocs.push(this.createIoC('domain', domain, 'malicious_domain', {
                associated_url: item.url,
                threat: item.threat,
                source: feedConfig.name,
                confidence: feedConfig.reliability,
                timestamp
              }));
            }
          } catch (e) {
            // Invalid URL, skip domain extraction
          }
        }
        break;

      case 'abuse_ch_threatfox':
        if (item.ioc_value) {
          const iocType = this.detectIoCType(item.ioc_value);
          iocs.push(this.createIoC(iocType, item.ioc_value, item.ioc_type, {
            malware_family: item.malware_malpedia,
            confidence_level: item.confidence_level,
            source: feedConfig.name,
            confidence: feedConfig.reliability,
            timestamp
          }));
        }
        break;

      case 'feodo_tracker':
        if (item.ip_address) {
          iocs.push(this.createIoC('ip', item.ip_address, 'c2_server', {
            port: item.port,
            malware: item.malware,
            status: item.status,
            source: feedConfig.name,
            confidence: feedConfig.reliability,
            timestamp
          }));
        }
        break;

      case 'bambenek_c2_domains':
        if (item.domain) {
          iocs.push(this.createIoC('domain', item.domain, 'c2_domain', {
            description: item.description,
            date_added: item.date,
            source: feedConfig.name,
            confidence: feedConfig.reliability,
            timestamp
          }));
        }
        break;

      case 'bambenek_c2_ips':
        if (item.ip) {
          iocs.push(this.createIoC('ip', item.ip, 'c2_server', {
            description: item.description,
            date_added: item.date,
            source: feedConfig.name,
            confidence: feedConfig.reliability,
            timestamp
          }));
        }
        break;

      default:
        // Generic extraction for unknown feeds
        const genericIoCs = this.extractGenericIoCs(item, feedConfig);
        iocs.push(...genericIoCs);
    }

    return iocs;
  }

  createIoC(type, value, category, metadata = {}) {
    const iocId = this.generateIoCId(type, value);
    
    return {
      id: iocId,
      type,
      value,
      category,
      metadata: {
        ...metadata,
        created: new Date().toISOString(),
        updated: new Date().toISOString()
      }
    };
  }

  extractGenericIoCs(data, feedConfig) {
    const iocs = [];
    const text = JSON.stringify(data);
    
    // Extract IPs
    const ips = this.extractIPs(text);
    ips.forEach(ip => {
      iocs.push(this.createIoC('ip', ip, 'generic', {
        source: feedConfig.name,
        confidence: feedConfig.reliability,
        extraction_method: 'pattern_match'
      }));
    });

    // Extract domains
    const domains = this.extractDomains(text);
    domains.forEach(domain => {
      iocs.push(this.createIoC('domain', domain, 'generic', {
        source: feedConfig.name,
        confidence: feedConfig.reliability,
        extraction_method: 'pattern_match'
      }));
    });

    // Extract hashes
    const hashes = this.extractHashes(text);
    hashes.forEach(hash => {
      const hashType = this.detectHashType(hash);
      iocs.push(this.createIoC('hash', hash, hashType, {
        source: feedConfig.name,
        confidence: feedConfig.reliability,
        extraction_method: 'pattern_match'
      }));
    });

    return iocs;
  }

  detectIoCType(value) {
    // IP address
    if (/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(value)) {
      return 'ip';
    }
    
    // Domain
    if (/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(value)) {
      return 'domain';
    }
    
    // URL
    if (/^https?:\/\//i.test(value)) {
      return 'url';
    }
    
    // Hash
    if (/^[a-fA-F0-9]+$/.test(value)) {
      if (value.length === 32) return 'hash';
      if (value.length === 40) return 'hash';
      if (value.length === 64) return 'hash';
    }
    
    // Email
    if (/@/.test(value) && /\.[a-zA-Z]{2,}/.test(value)) {
      return 'email';
    }
    
    return 'unknown';
  }

  detectHashType(hash) {
    switch (hash.length) {
      case 32: return 'md5';
      case 40: return 'sha1';
      case 64: return 'sha256';
      case 128: return 'sha512';
      default: return 'unknown_hash';
    }
  }

  extractIPs(text) {
    const ipRegex = /\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g;
    const matches = text.match(ipRegex) || [];
    return [...new Set(matches.filter(ip => this.isValidIP(ip)))];
  }

  extractDomains(text) {
    const domainRegex = /\b[a-zA-Z0-9-]+\.[a-zA-Z]{2,}\b/g;
    const matches = text.match(domainRegex) || [];
    return [...new Set(matches.filter(domain => 
      !domain.includes('example.') && 
      !domain.includes('test.') &&
      !domain.includes('localhost')
    ))];
  }

  extractHashes(text) {
    const hashRegex = /\b[a-fA-F0-9]{32,128}\b/g;
    const matches = text.match(hashRegex) || [];
    return [...new Set(matches)];
  }

  isValidIP(ip) {
    const parts = ip.split('.');
    return parts.length === 4 && parts.every(part => {
      const num = parseInt(part, 10);
      return num >= 0 && num <= 255;
    });
  }

  generateIoCId(type, value) {
    const combined = `${type}:${value}`;
    return crypto.createHash('sha256').update(combined).digest('hex');
  }

  addIoC(ioc) {
    const existing = this.iocDatabase.get(ioc.id);
    
    if (existing) {
      // Update existing IoC with new metadata
      existing.metadata.updated = new Date().toISOString();
      existing.metadata.sources = existing.metadata.sources || [];
      
      if (!existing.metadata.sources.includes(ioc.metadata.source)) {
        existing.metadata.sources.push(ioc.metadata.source);
      }
      
      // Merge metadata
      existing.metadata = { ...existing.metadata, ...ioc.metadata };
      
    } else {
      // Add new IoC
      ioc.metadata.sources = [ioc.metadata.source];
      this.iocDatabase.set(ioc.id, ioc);
    }
  }

  async loadIoCDatabase() {
    try {
      const dbPath = 'data/iocs/ioc-database.json';
      if (await fs.pathExists(dbPath)) {
        const data = await fs.readJson(dbPath);
        this.iocDatabase = new Map(Object.entries(data));
        logger.info(`Loaded ${this.iocDatabase.size} IoCs from database`);
      }
    } catch (error) {
      logger.warn('Could not load IoC database:', error);
    }
  }

  async saveIoCDatabase() {
    try {
      const dbPath = 'data/iocs/ioc-database.json';
      const data = Object.fromEntries(this.iocDatabase);
      await fs.writeJson(dbPath, data, { spaces: 2 });
      
      // Save feed update timestamps
      const timestampsPath = 'data/iocs/feed-timestamps.json';
      const timestamps = Object.fromEntries(this.lastUpdated);
      await fs.writeJson(timestampsPath, timestamps, { spaces: 2 });
      
      logger.info(`Saved ${this.iocDatabase.size} IoCs to database`);
    } catch (error) {
      logger.error('Error saving IoC database:', error);
    }
  }

  async searchIoCs(query) {
    const results = [];
    const searchTerm = query.toLowerCase();
    
    for (const ioc of this.iocDatabase.values()) {
      if (ioc.value.toLowerCase().includes(searchTerm) ||
          ioc.type.toLowerCase().includes(searchTerm) ||
          ioc.category.toLowerCase().includes(searchTerm) ||
          JSON.stringify(ioc.metadata).toLowerCase().includes(searchTerm)) {
        results.push(ioc);
      }
    }
    
    return results;
  }

  async getIoCsByType(type) {
    const results = [];
    for (const ioc of this.iocDatabase.values()) {
      if (ioc.type === type) {
        results.push(ioc);
      }
    }
    return results;
  }

  async getIoCsBySource(source) {
    const results = [];
    for (const ioc of this.iocDatabase.values()) {
      if (ioc.metadata.sources && ioc.metadata.sources.includes(source)) {
        results.push(ioc);
      }
    }
    return results;
  }

  async getIoCsForHunting(filters = {}) {
    let iocs = Array.from(this.iocDatabase.values());
    
    // Apply filters
    if (filters.type) {
      iocs = iocs.filter(ioc => ioc.type === filters.type);
    }
    
    if (filters.category) {
      iocs = iocs.filter(ioc => ioc.category === filters.category);
    }
    
    if (filters.confidence) {
      iocs = iocs.filter(ioc => ioc.metadata.confidence === filters.confidence);
    }
    
    if (filters.malware_family) {
      iocs = iocs.filter(ioc => 
        ioc.metadata.malware_family === filters.malware_family ||
        ioc.metadata.malware === filters.malware_family
      );
    }
    
    if (filters.age_days) {
      const cutoffDate = new Date(Date.now() - (filters.age_days * 24 * 60 * 60 * 1000));
      iocs = iocs.filter(ioc => new Date(ioc.metadata.updated) >= cutoffDate);
    }
    
    // Sort by confidence and recency
    iocs.sort((a, b) => {
      const confidenceOrder = { 'high': 3, 'medium': 2, 'low': 1 };
      const aConf = confidenceOrder[a.metadata.confidence] || 0;
      const bConf = confidenceOrder[b.metadata.confidence] || 0;
      
      if (aConf !== bConf) return bConf - aConf;
      
      return new Date(b.metadata.updated) - new Date(a.metadata.updated);
    });
    
    return iocs;
  }

  async getStatistics() {
    const stats = {
      total_iocs: this.iocDatabase.size,
      by_type: {},
      by_category: {},
      by_source: {},
      by_confidence: {},
      last_updated: new Date().toISOString()
    };
    
    for (const ioc of this.iocDatabase.values()) {
      // Count by type
      stats.by_type[ioc.type] = (stats.by_type[ioc.type] || 0) + 1;
      
      // Count by category
      stats.by_category[ioc.category] = (stats.by_category[ioc.category] || 0) + 1;
      
      // Count by confidence
      const conf = ioc.metadata.confidence || 'unknown';
      stats.by_confidence[conf] = (stats.by_confidence[conf] || 0) + 1;
      
      // Count by sources
      if (ioc.metadata.sources) {
        ioc.metadata.sources.forEach(source => {
          stats.by_source[source] = (stats.by_source[source] || 0) + 1;
        });
      }
    }
    
    return stats;
  }
}