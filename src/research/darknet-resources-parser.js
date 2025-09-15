/**
 * Darknet Resources Parser - Extracts ALL URLs from darknet-resources.md
 * This is the missing link between your gold mine resource list and the agent swarm
 */

import fs from 'fs-extra';
import path from 'path';
import { logger } from '../utils/logger.js';

export class DarknetResourcesParser {
  constructor() {
    this.resourceFilePath = path.join(process.cwd(), 'data', 'discovery', 'darknet-resources.md');
    this.parsedResources = new Map();
    this.urlPattern = /https?:\/\/[^\s\)]+/g;
    this.categories = {
      'ransomware': ['ransomware', 'ransom', 'victim', 'leak'],
      'breach_tracking': ['breach', 'pwned', 'data breach', 'notification'],
      'malware': ['malware', 'virus', 'trojan', 'exploit'],
      'iocs': ['ioc', 'indicator', 'hash', 'domain', 'ip'],
      'government': ['cisa', 'fbi', 'ncsc', 'government'],
      'threat_intel': ['threat', 'intelligence', 'apt', 'actor'],
      'cryptocurrency': ['bitcoin', 'crypto', 'blockchain', 'wallet'],
      'api': ['api', 'json', 'rest', 'endpoint'],
      'feeds': ['feed', 'rss', 'xml', 'csv']
    };
  }

  /**
   * Parse the darknet-resources.md file and extract ALL URLs with metadata
   */
  async parseResources() {
    try {
      logger.info('🔍 Parsing darknet-resources.md for URLs...');
      
      const content = await fs.readFile(this.resourceFilePath, 'utf-8');
      const lines = content.split('\n');
      
      let currentSection = 'unknown';
      let currentSubsection = 'unknown';
      let urlCount = 0;
      let apiCount = 0;
      
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i].trim();
        
        // Track sections for context
        if (line.startsWith('## ')) {
          currentSection = this.extractSectionName(line);
        } else if (line.startsWith('### ')) {
          currentSubsection = this.extractSectionName(line);
        }
        
        // Extract URLs from current line
        const urls = line.match(this.urlPattern);
        if (urls) {
          for (const url of urls) {
            const cleanUrl = this.cleanUrl(url);
            if (this.isValidThreatIntelUrl(cleanUrl)) {
              const resource = this.createResourceObject(
                cleanUrl, 
                line, 
                currentSection, 
                currentSubsection,
                i + 1
              );
              
              this.parsedResources.set(cleanUrl, resource);
              urlCount++;
              
              if (resource.isApi) apiCount++;
            }
          }
        }
      }
      
      logger.info(`✅ Extracted ${urlCount} URLs (${apiCount} APIs) from darknet-resources.md`);
      return Array.from(this.parsedResources.values());
      
    } catch (error) {
      logger.error('❌ Failed to parse darknet-resources.md:', error);
      throw error;
    }
  }

  /**
   * Clean and normalize URLs
   */
  cleanUrl(url) {
    // Remove trailing punctuation
    return url.replace(/[,\.\)\]]+$/, '');
  }

  /**
   * Create rich resource object with metadata
   */
  createResourceObject(url, context, section, subsection, lineNumber) {
    const domain = this.extractDomain(url);
    const categories = this.categorizeResource(url, context);
    const confidence = this.calculateConfidence(url, context, section);
    
    return {
      url,
      domain,
      categories,
      section,
      subsection,
      context: context.substring(0, 200), // First 200 chars for context
      lineNumber,
      confidence,
      isApi: this.isApiUrl(url, context),
      isFree: this.isFreeResource(context),
      isGovernment: this.isGovernmentSource(url, context),
      priority: this.calculatePriority(url, context, section),
      source: 'darknet-resources.md',
      discoveredAt: new Date().toISOString(),
      status: 'discovered',
      qualityIndicators: this.extractQualityIndicators(context)
    };
  }

  /**
   * Determine if URL is API-related
   */
  isApiUrl(url, context) {
    const apiIndicators = [
      '/api/', '/api', 'api.', 'api-',
      '/export/', '/downloads/',
      '.json', '.csv', '.xml',
      'rest', 'endpoint', 'feeds'
    ];
    
    const combined = `${url} ${context}`.toLowerCase();
    return apiIndicators.some(indicator => combined.includes(indicator));
  }

  /**
   * Determine if resource is free
   */
  isFreeResource(context) {
    const freeIndicators = ['free', 'no cost', 'gratis', 'open source', 'community'];
    const paidIndicators = ['premium', '$', 'paid', 'subscription', 'enterprise'];
    
    const lowerContext = context.toLowerCase();
    
    // Explicitly marked as paid
    if (paidIndicators.some(indicator => lowerContext.includes(indicator))) {
      return false;
    }
    
    // Explicitly marked as free or no mention (assume free)
    return freeIndicators.some(indicator => lowerContext.includes(indicator)) || 
           !paidIndicators.some(indicator => lowerContext.includes(indicator));
  }

  /**
   * Determine if source is government
   */
  isGovernmentSource(url, context) {
    const govDomains = ['.gov', '.mil', '.fed'];
    const govIndicators = ['cisa', 'fbi', 'ncsc', 'government', 'federal', 'dhs'];
    
    const combined = `${url} ${context}`.toLowerCase();
    return govDomains.some(domain => url.includes(domain)) ||
           govIndicators.some(indicator => combined.includes(indicator));
  }

  /**
   * Calculate resource priority (1-10)
   */
  calculatePriority(url, context, section) {
    let priority = 5; // Base priority
    
    // Government sources get high priority
    if (this.isGovernmentSource(url, context)) priority += 3;
    
    // Free APIs get high priority
    if (this.isApiUrl(url, context) && this.isFreeResource(context)) priority += 2;
    
    // Established domains get bonus
    if (this.isEstablishedDomain(url)) priority += 1;
    
    // Real-time/active sources get bonus
    if (context.toLowerCase().includes('real-time') || 
        context.toLowerCase().includes('active')) priority += 1;
    
    // Section-based priority
    if (section.toLowerCase().includes('ransomware')) priority += 1;
    if (section.toLowerCase().includes('api')) priority += 1;
    
    return Math.min(10, priority);
  }

  /**
   * Check if domain is established/trusted
   */
  isEstablishedDomain(url) {
    const establishedDomains = [
      'abuse.ch', 'cisa.gov', 'virustotal.com', 'hybrid-analysis.com',
      'misp-project.org', 'alienvault.com', 'spamhaus.org', 'team-cymru.com',
      'malwaredomainlist.com', 'github.com', 'ransomware.live'
    ];
    
    return establishedDomains.some(domain => url.includes(domain));
  }

  /**
   * Categorize resource based on URL and context
   */
  categorizeResource(url, context) {
    const categories = [];
    const combined = `${url} ${context}`.toLowerCase();
    
    for (const [category, keywords] of Object.entries(this.categories)) {
      if (keywords.some(keyword => combined.includes(keyword))) {
        categories.push(category);
      }
    }
    
    return categories.length > 0 ? categories : ['general'];
  }

  /**
   * Calculate confidence score (0-100)
   */
  calculateConfidence(url, context, section) {
    let confidence = 50; // Base confidence
    
    // Government sources get high confidence
    if (this.isGovernmentSource(url, context)) confidence += 30;
    
    // Established domains get bonus
    if (this.isEstablishedDomain(url)) confidence += 20;
    
    // HTTPS gets bonus
    if (url.startsWith('https://')) confidence += 10;
    
    // API endpoints get bonus
    if (this.isApiUrl(url, context)) confidence += 10;
    
    // Context mentions "active" or "updated"
    if (context.toLowerCase().includes('active') || 
        context.toLowerCase().includes('updated')) confidence += 5;
    
    return Math.min(100, confidence);
  }

  /**
   * Extract quality indicators from context
   */
  extractQualityIndicators(context) {
    const indicators = {
      hasStatus: /Status:.*✅|Status:.*Active/i.test(context),
      hasApi: /API.*Available|JSON.*feeds/i.test(context),
      isUpdated: /updated|recent|current/i.test(context),
      hasCoverage: /\d+.*groups|\d+.*sources/i.test(context),
      isFree: /FREE|no cost/i.test(context)
    };
    
    return indicators;
  }

  /**
   * Filter resources by criteria
   */
  filterResources(resources, criteria = {}) {
    return resources.filter(resource => {
      if (criteria.minConfidence && resource.confidence < criteria.minConfidence) return false;
      if (criteria.freeOnly && !resource.isFree) return false;
      if (criteria.apisOnly && !resource.isApi) return false;
      if (criteria.governmentOnly && !resource.isGovernment) return false;
      if (criteria.categories && !criteria.categories.some(cat => resource.categories.includes(cat))) return false;
      if (criteria.minPriority && resource.priority < criteria.minPriority) return false;
      
      return true;
    });
  }

  /**
   * Get prioritized resource URLs for web crawler
   */
  getPrioritizedUrls(maxUrls = 100) {
    const resources = Array.from(this.parsedResources.values());
    
    // Sort by priority (high to low), then confidence (high to low)
    const sorted = resources.sort((a, b) => {
      if (a.priority !== b.priority) return b.priority - a.priority;
      return b.confidence - a.confidence;
    });
    
    return sorted.slice(0, maxUrls).map(r => r.url);
  }

  /**
   * Get API-specific resources
   */
  getApiResources() {
    const resources = Array.from(this.parsedResources.values());
    return resources.filter(r => r.isApi).sort((a, b) => b.priority - a.priority);
  }

  /**
   * Get free resources only
   */
  getFreeResources() {
    const resources = Array.from(this.parsedResources.values());
    return resources.filter(r => r.isFree).sort((a, b) => b.confidence - a.confidence);
  }

  /**
   * Generate statistics report
   */
  generateStats() {
    const resources = Array.from(this.parsedResources.values());
    const total = resources.length;
    
    return {
      total,
      byCategory: this.groupByField(resources, 'categories'),
      byPriority: this.groupByField(resources, 'priority'),
      apis: resources.filter(r => r.isApi).length,
      free: resources.filter(r => r.isFree).length,
      government: resources.filter(r => r.isGovernment).length,
      highConfidence: resources.filter(r => r.confidence >= 80).length,
      topDomains: this.getTopDomains(resources),
      averageConfidence: Math.round(resources.reduce((sum, r) => sum + r.confidence, 0) / total)
    };
  }

  groupByField(resources, field) {
    const groups = {};
    resources.forEach(r => {
      const value = Array.isArray(r[field]) ? r[field] : [r[field]];
      value.forEach(v => {
        groups[v] = (groups[v] || 0) + 1;
      });
    });
    return groups;
  }

  getTopDomains(resources, limit = 10) {
    const domains = {};
    resources.forEach(r => {
      domains[r.domain] = (domains[r.domain] || 0) + 1;
    });
    
    return Object.entries(domains)
      .sort(([,a], [,b]) => b - a)
      .slice(0, limit)
      .map(([domain, count]) => ({ domain, count }));
  }

  extractDomain(url) {
    try {
      return new URL(url).hostname.replace('www.', '');
    } catch {
      return 'unknown';
    }
  }

  extractSectionName(line) {
    return line.replace(/^#+\s*/, '').trim().toLowerCase();
  }

  isValidThreatIntelUrl(url) {
    // Basic validation
    if (!url.startsWith('http')) return false;
    if (url.length > 2000) return false; // Suspiciously long
    
    // Skip obvious non-threat-intel URLs
    const skipDomains = ['facebook.com', 'twitter.com', 'linkedin.com', 'google.com'];
    return !skipDomains.some(domain => url.includes(domain));
  }

  /**
   * Save parsed resources to file
   */
  async saveResources(outputPath = null) {
    const filePath = outputPath || path.join(process.cwd(), 'data', 'discovery', 'parsed-darknet-resources.json');
    
    const output = {
      generatedAt: new Date().toISOString(),
      source: 'darknet-resources.md',
      statistics: this.generateStats(),
      resources: Array.from(this.parsedResources.values())
    };
    
    await fs.ensureDir(path.dirname(filePath));
    await fs.writeJson(filePath, output, { spaces: 2 });
    
    logger.info(`💾 Saved ${output.resources.length} parsed resources to ${filePath}`);
    return filePath;
  }
}

export default DarknetResourcesParser;