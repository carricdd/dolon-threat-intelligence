import axios from 'axios';
import * as cheerio from 'cheerio';
import cron from 'node-cron';
import fs from 'fs-extra';
import path from 'path';
import { logger } from '../utils/logger.js';

export class DiscoveryAgent {
  constructor(config) {
    this.config = config;
    this.discoveredSources = new Map();
    this.isRunning = false;
  }

  async initialize() {
    await fs.ensureDir('data/discovery');
    await this.loadDiscoveredSources();
    logger.info('Discovery agent initialized');
  }

  async loadDiscoveredSources() {
    try {
      const sourcesPath = 'data/discovery/sources.json';
      if (await fs.pathExists(sourcesPath)) {
        const sources = await fs.readJson(sourcesPath);
        this.discoveredSources = new Map(Object.entries(sources));
      }
    } catch (error) {
      logger.warn('Could not load discovered sources:', error);
    }
  }

  async saveDiscoveredSources() {
    try {
      const sourcesPath = 'data/discovery/sources.json';
      const sourcesObj = Object.fromEntries(this.discoveredSources);
      await fs.writeJson(sourcesPath, sourcesObj, { spaces: 2 });
    } catch (error) {
      logger.error('Could not save discovered sources:', error);
    }
  }

  startContinuousDiscovery() {
    if (this.isRunning) return;

    const interval = this.config.get('discovery.scanInterval') || 7200000; // 2 hours default
    
    // Schedule discovery runs
    cron.schedule('0 */2 * * *', async () => { // Every 2 hours
      await this.discoverNewSources();
    });

    this.isRunning = true;
    logger.info('Continuous discovery started');

    // Run initial discovery
    this.discoverNewSources();
  }

  async discoverNewSources() {
    logger.info('Starting source discovery');
    
    try {
      // Discover from cybersecurity news aggregators
      await this.discoverFromNewsAggregators();
      
      // Discover from threat intelligence feeds
      await this.discoverFromThreatFeeds();
      
      // Discover from social media monitoring
      await this.discoverFromSocialMedia();
      
      // Save discovered sources
      await this.saveDiscoveredSources();
      
      logger.info(`Discovery completed. Found ${this.discoveredSources.size} sources total`);
    } catch (error) {
      logger.error('Error during source discovery:', error);
    }
  }

  async discoverFromNewsAggregators() {
    const newsAggregators = [
      'https://www.darkreading.com/',
      'https://krebsonsecurity.com/',
      'https://www.bleepingcomputer.com/',
      'https://thecyberexpress.com',
      'https://cyberscoop.com',
      'https://www.securityweek.com'
    ];

    for (const url of newsAggregators) {
      try {
        const response = await axios.get(url, { timeout: 10000 });
        const $ = cheerio.load(response.data);
        
        // Extract RSS feed links
        $('link[type="application/rss+xml"], link[type="application/atom+xml"]').each((i, el) => {
          const feedUrl = $(el).attr('href');
          if (feedUrl) {
            this.addDiscoveredSource(feedUrl, 'rss', 'news-aggregator');
          }
        });

        // Extract article links with threat intelligence keywords
        $('a').each((i, el) => {
          const href = $(el).attr('href');
          const text = $(el).text().toLowerCase();
          
          if (href && this.containsThreatKeywords(text)) {
            const fullUrl = new URL(href, url).href;
            this.addDiscoveredSource(fullUrl, 'article', 'news-aggregator');
          }
        });

      } catch (error) {
        logger.warn(`Failed to discover from ${url}:`, error.message);
      }
    }
  }

  async discoverFromThreatFeeds() {
    const threatFeedSources = [
      'https://github.com/topics/threat-intelligence',
      'https://github.com/topics/cybersecurity-feeds',
      'https://www.misp-project.org/feeds/',
      'https://github.com/joshhighet/ransomwatch',
      'https://github.com/JMousqueton/ransomware.live',
      'https://github.com/RansomLook/RansomLook',
      'https://github.com/aptnotes/data',
      'https://api.ransomware.live',
      'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'
    ];

    for (const url of threatFeedSources) {
      try {
        const response = await axios.get(url, { timeout: 10000 });
        const $ = cheerio.load(response.data);
        
        // Extract GitHub repositories and feed URLs
        $('a[href*="github.com"], a[href*=".json"], a[href*=".xml"]').each((i, el) => {
          const href = $(el).attr('href');
          if (href && this.isValidThreatFeedUrl(href)) {
            const fullUrl = new URL(href, url).href;
            this.addDiscoveredSource(fullUrl, 'threat-feed', 'curated-list');
          }
        });

      } catch (error) {
        logger.warn(`Failed to discover from ${url}:`, error.message);
      }
    }
  }

  async discoverFromSocialMedia() {
    // Note: This would require API keys for full implementation
    // For now, we'll simulate social media discovery
    
    const simulatedFindings = [
      {
        url: 'https://twitter.com/threatintel',
        type: 'social-feed',
        source: 'social-media',
        score: 0.8
      },
      {
        url: 'https://www.reddit.com/r/cybersecurity/',
        type: 'forum',
        source: 'social-media',
        score: 0.7
      }
    ];

    simulatedFindings.forEach(finding => {
      this.addDiscoveredSource(finding.url, finding.type, finding.source, finding.score);
    });

    logger.info('Social media discovery completed (simulated)');
  }

  addDiscoveredSource(url, type, source, score = null) {
    if (!this.discoveredSources.has(url)) {
      const sourceInfo = {
        url,
        type,
        source,
        discoveredAt: new Date().toISOString(),
        score: score || this.calculateReputationScore(url),
        lastChecked: null,
        active: true
      };
      
      this.discoveredSources.set(url, sourceInfo);
      logger.debug(`Discovered new source: ${url}`);
    }
  }

  calculateReputationScore(url) {
    // Simple scoring based on domain reputation
    const domain = new URL(url).hostname.toLowerCase();
    
    if (domain.includes('github.com') || domain.includes('misp') || domain.includes('cert')) return 0.9;
    if (domain.includes('darkread') || domain.includes('krebs') || domain.includes('bleeping')) return 0.8;
    if (domain.includes('reddit') || domain.includes('twitter')) return 0.6;
    
    return 0.5; // Default score
  }

  containsThreatKeywords(text) {
    const keywords = [
      'breach', 'malware', 'ransomware', 'apt', 'vulnerability',
      'exploit', 'phishing', 'cybersecurity', 'threat', 'attack',
      'incident', 'compromise', 'backdoor', 'trojan', 'botnet'
    ];
    
    return keywords.some(keyword => text.includes(keyword));
  }

  isValidThreatFeedUrl(url) {
    try {
      const parsed = new URL(url);
      return (
        parsed.protocol === 'https:' &&
        (url.includes('feed') || url.includes('threat') || url.includes('intel') ||
         url.endsWith('.json') || url.endsWith('.xml') || url.endsWith('.csv'))
      );
    } catch {
      return false;
    }
  }

  async getDiscoveredSources(filters = {}) {
    let sources = Array.from(this.discoveredSources.values());
    
    if (filters.type) {
      sources = sources.filter(s => s.type === filters.type);
    }
    
    if (filters.minScore) {
      sources = sources.filter(s => s.score >= filters.minScore);
    }
    
    if (filters.active !== undefined) {
      sources = sources.filter(s => s.active === filters.active);
    }
    
    return sources.sort((a, b) => b.score - a.score);
  }
}