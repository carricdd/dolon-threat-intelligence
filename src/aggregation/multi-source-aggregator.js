import { createClient } from '@supabase/supabase-js';
import axios from 'axios';
import * as cheerio from 'cheerio';
import { readFileSync, writeFileSync, existsSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

export class MultiSourceAggregator {
  constructor() {
    this.supabase = null;
    this.initialized = false;
    this.sources = new Map();
    this.aggregationRules = new Map();
    this.deduplicationCache = new Map();
    
    this.registerDefaultSources();
    this.registerAggregationRules();
  }

  async initialize() {
    try {
      const config = this.loadConfig();
      
      this.supabase = createClient(
        config.DOLON_SUPABASE_URL,
        config.DOLON_SUPABASE_SERVICE_KEY
      );

      this.initialized = true;
      console.log('✅ Multi-Source Aggregator initialized');
      return true;

    } catch (error) {
      console.error('❌ Failed to initialize Multi-Source Aggregator:', error.message);
      return false;
    }
  }

  loadConfig() {
    const envLocalPath = join(__dirname, '../../.env.local');
    const envLocal = readFileSync(envLocalPath, 'utf8')
      .split('\n')
      .filter(line => line.includes('='))
      .reduce((config, line) => {
        const [key, value] = line.split('=');
        config[key] = value.replace(/"/g, '');
        return config;
      }, {});

    return envLocal;
  }

  registerDefaultSources() {
    // OSINT Breach Tracking Sources
    this.sources.set('ransomware_blog', {
      name: 'Ransomware Blog Tracker',
      url: 'https://www.ransomware.org/',
      type: 'web_scraping',
      frequency: 'daily',
      enabled: true,
      parser: this.parseRansomwareBlog.bind(this)
    });

    this.sources.set('have_i_been_pwned', {
      name: 'Have I Been Pwned',
      url: 'https://haveibeenpwned.com/api/v3/breaches',
      type: 'api',
      frequency: 'weekly',
      enabled: false, // Requires API key
      parser: this.parseHIBPData.bind(this)
    });

    this.sources.set('cisa_advisories', {
      name: 'CISA Security Advisories',
      url: 'https://www.cisa.gov/uscert/ncas/alerts',
      type: 'rss_feed',
      frequency: 'daily',
      enabled: true,
      parser: this.parseCISAAdvisories.bind(this)
    });

    this.sources.set('threatpost', {
      name: 'Threatpost News Feed',
      url: 'https://threatpost.com/feed/',
      type: 'rss_feed',
      frequency: 'daily',
      enabled: true,
      parser: this.parseThreatpostFeed.bind(this)
    });

    this.sources.set('bleeping_computer', {
      name: 'BleepingComputer Security News',
      url: 'https://www.bleepingcomputer.com/feed/',
      type: 'rss_feed',
      frequency: 'daily',
      enabled: true,
      parser: this.parseGenericRSSFeed.bind(this)
    });

    this.sources.set('local_json_feeds', {
      name: 'Local JSON Data Feeds',
      url: 'file://data/',
      type: 'local_files',
      frequency: 'on_demand',
      enabled: true,
      parser: this.parseLocalJSONFeeds.bind(this)
    });
  }

  registerAggregationRules() {
    this.aggregationRules.set('threat_actor_dedup', {
      field: 'name',
      similarityThreshold: 0.85,
      mergeStrategy: 'most_recent',
      aliasHandling: 'merge_arrays'
    });

    this.aggregationRules.set('victim_company_dedup', {
      field: 'company_name',
      similarityThreshold: 0.90,
      mergeStrategy: 'most_complete',
      industries: 'normalize_names'
    });

    this.aggregationRules.set('campaign_dedup', {
      field: 'campaign_name',
      similarityThreshold: 0.80,
      mergeStrategy: 'merge_dates',
      timeWindow: 30 // days
    });

    this.aggregationRules.set('ioc_dedup', {
      field: 'value',
      similarityThreshold: 1.0, // Exact match for IoCs
      mergeStrategy: 'merge_sources',
      typeNormalization: true
    });
  }

  async aggregateFromAllSources() {
    if (!this.initialized) {
      throw new Error('Aggregator not initialized');
    }

    console.log('🔄 Starting multi-source aggregation...');
    
    const results = {
      sources_processed: 0,
      total_records: 0,
      new_records: 0,
      deduped_records: 0,
      errors: []
    };

    for (const [sourceId, source] of this.sources) {
      if (!source.enabled) {
        console.log(`⏭️  Skipping disabled source: ${source.name}`);
        continue;
      }

      try {
        console.log(`📥 Processing source: ${source.name}`);
        
        const sourceData = await this.fetchFromSource(source);
        const normalizedData = await this.normalizeSourceData(sourceId, sourceData);
        const dedupedData = await this.deduplicateData(normalizedData);
        const storedCount = await this.storeAggregatedData(dedupedData);

        results.sources_processed++;
        results.total_records += normalizedData.length;
        results.new_records += storedCount;
        results.deduped_records += (normalizedData.length - storedCount);

        console.log(`✅ ${source.name}: ${storedCount}/${normalizedData.length} new records stored`);

      } catch (error) {
        console.error(`❌ Failed to process ${source.name}:`, error.message);
        results.errors.push({ source: sourceId, error: error.message });
      }
    }

    console.log('🎉 Multi-source aggregation completed');
    console.log(`📊 Summary: ${results.new_records} new records from ${results.sources_processed} sources`);
    
    return results;
  }

  async fetchFromSource(source) {
    switch (source.type) {
      case 'web_scraping':
        return await this.scrapeWebSource(source);
      case 'api':
        return await this.fetchAPISource(source);
      case 'rss_feed':
        return await this.fetchRSSFeed(source);
      case 'local_files':
        return await this.fetchLocalFiles(source);
      default:
        throw new Error(`Unsupported source type: ${source.type}`);
    }
  }

  async scrapeWebSource(source) {
    const response = await axios.get(source.url, {
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; Dolon-ThreatIntel/1.0)'
      },
      timeout: 30000
    });

    const $ = cheerio.load(response.data);
    return source.parser($, response.data);
  }

  async fetchAPISource(source) {
    const response = await axios.get(source.url, {
      headers: {
        'User-Agent': 'Dolon-ThreatIntel/1.0',
        'Accept': 'application/json'
      },
      timeout: 30000
    });

    return source.parser(response.data);
  }

  async fetchRSSFeed(source) {
    const response = await axios.get(source.url, {
      headers: {
        'User-Agent': 'Dolon-ThreatIntel/1.0'
      },
      timeout: 30000
    });

    const $ = cheerio.load(response.data, { xmlMode: true });
    return source.parser($, response.data);
  }

  async fetchLocalFiles(source) {
    const dataDir = join(__dirname, '../../data');
    return source.parser(dataDir);
  }

  // Source-specific parsers
  async parseRansomwareBlog($, html) {
    const victims = [];
    
    $('.post-title').each((i, element) => {
      const title = $(element).text().trim();
      const link = $(element).find('a').attr('href');
      const date = $(element).closest('.post').find('.post-date').text().trim();
      
      if (title && title.toLowerCase().includes('victim')) {
        const companyMatch = title.match(/victim:\s*([^-]+)/i);
        if (companyMatch) {
          victims.push({
            company_name: companyMatch[1].trim(),
            source_url: link,
            date_discovered: this.parseDate(date),
            source: 'ransomware_blog',
            description: title,
            industry: null, // Will be enriched later
            country: null
          });
        }
      }
    });

    return victims;
  }

  async parseHIBPData(data) {
    return data.map(breach => ({
      company_name: breach.Name,
      date_discovered: breach.BreachDate,
      description: breach.Description,
      industry: null,
      country: null,
      data_types_affected: breach.DataClasses,
      accounts_affected: breach.PwnCount,
      source: 'have_i_been_pwned',
      source_url: `https://haveibeenpwned.com/breach/${breach.Name}`
    }));
  }

  async parseCISAAdvisories($, xml) {
    const advisories = [];
    
    $('item').each((i, element) => {
      const title = $(element).find('title').text();
      const link = $(element).find('link').text();
      const pubDate = $(element).find('pubDate').text();
      const description = $(element).find('description').text();
      
      advisories.push({
        title,
        source_url: link,
        date_discovered: this.parseDate(pubDate),
        description,
        source: 'cisa_advisories',
        severity: this.extractSeverityFromTitle(title)
      });
    });

    return advisories;
  }

  async parseThreatpostFeed($, xml) {
    const articles = [];
    
    $('item').each((i, element) => {
      const title = $(element).find('title').text();
      const link = $(element).find('link').text();
      const pubDate = $(element).find('pubDate').text();
      const description = $(element).find('description').text();
      
      // Extract potential threat actor names and IoCs
      const threatActors = this.extractThreatActors(title + ' ' + description);
      const iocs = this.extractIOCs(description);
      
      articles.push({
        title,
        source_url: link,
        date_discovered: this.parseDate(pubDate),
        description,
        source: 'threatpost',
        threat_actors: threatActors,
        iocs: iocs
      });
    });

    return articles;
  }

  async parseGenericRSSFeed($, xml) {
    const items = [];
    
    $('item').each((i, element) => {
      const title = $(element).find('title').text();
      const link = $(element).find('link').text();
      const pubDate = $(element).find('pubDate').text();
      const description = $(element).find('description').text();
      
      items.push({
        title,
        source_url: link,
        date_discovered: this.parseDate(pubDate),
        description,
        source: 'generic_rss'
      });
    });

    return items;
  }

  async parseLocalJSONFeeds(dataDir) {
    const records = [];
    const files = ['victims.json', 'threat_actors.json', 'campaigns.json', 'iocs.json'];
    
    for (const file of files) {
      const filePath = join(dataDir, file);
      
      if (existsSync(filePath)) {
        try {
          const data = JSON.parse(readFileSync(filePath, 'utf8'));
          
          if (Array.isArray(data)) {
            data.forEach(record => {
              record.source = `local_${file.replace('.json', '')}`;
              records.push(record);
            });
          }
          
        } catch (error) {
          console.warn(`⚠️ Could not parse ${file}: ${error.message}`);
        }
      }
    }

    return records;
  }

  async normalizeSourceData(sourceId, rawData) {
    const normalized = [];

    for (const record of rawData) {
      try {
        const normalizedRecord = await this.normalizeRecord(sourceId, record);
        if (normalizedRecord) {
          normalized.push(normalizedRecord);
        }
      } catch (error) {
        console.warn(`⚠️ Failed to normalize record from ${sourceId}:`, error.message);
      }
    }

    return normalized;
  }

  async normalizeRecord(sourceId, record) {
    const normalized = {
      ...record,
      source_id: sourceId,
      created_at: new Date().toISOString(),
      normalized_at: new Date().toISOString()
    };

    // Normalize company names
    if (record.company_name) {
      normalized.company_name = this.normalizeCompanyName(record.company_name);
    }

    // Normalize industries
    if (record.industry) {
      normalized.industry = this.normalizeIndustryName(record.industry);
    }

    // Normalize countries
    if (record.country) {
      normalized.country = this.normalizeCountryName(record.country);
    }

    // Normalize dates
    if (record.date_discovered) {
      normalized.date_discovered = this.normalizeDate(record.date_discovered);
    }

    // Generate deduplication hash
    normalized.dedup_hash = this.generateDeduplicationHash(normalized);

    return normalized;
  }

  async deduplicateData(data) {
    const deduped = [];
    const seenHashes = new Set();

    for (const record of data) {
      if (!seenHashes.has(record.dedup_hash)) {
        deduped.push(record);
        seenHashes.add(record.dedup_hash);
      }
    }

    console.log(`📊 Deduplicated: ${data.length} -> ${deduped.length} records`);
    return deduped;
  }

  async storeAggregatedData(data) {
    let storedCount = 0;

    for (const record of data) {
      try {
        const tableName = this.determineTargetTable(record);
        const existingRecord = await this.checkForExistingRecord(tableName, record);

        if (!existingRecord) {
          await this.insertRecord(tableName, record);
          storedCount++;
        } else {
          await this.updateExistingRecord(tableName, existingRecord, record);
        }

      } catch (error) {
        console.warn('⚠️ Failed to store record:', error.message);
      }
    }

    return storedCount;
  }

  determineTargetTable(record) {
    if (record.company_name && !record.campaign_name) {
      return 'victims';
    }
    if (record.campaign_name || record.threat_actor) {
      return 'campaigns';
    }
    if (record.ioc_type || record.value) {
      return 'iocs';
    }
    if (record.name && record.aliases) {
      return 'threat_actors';
    }
    
    return 'raw_intelligence'; // Fallback table for unstructured data
  }

  async checkForExistingRecord(tableName, record) {
    const { data, error } = await this.supabase
      .from(tableName)
      .select('*')
      .eq('dedup_hash', record.dedup_hash)
      .single();

    if (error && error.code !== 'PGRST116') { // PGRST116 = no rows found
      throw error;
    }

    return data;
  }

  async insertRecord(tableName, record) {
    const { error } = await this.supabase
      .from(tableName)
      .insert([record]);

    if (error) {
      throw error;
    }
  }

  async updateExistingRecord(tableName, existing, newRecord) {
    // Merge strategy based on source priority and data completeness
    const merged = this.mergeRecords(existing, newRecord);
    
    const { error } = await this.supabase
      .from(tableName)
      .update(merged)
      .eq('id', existing.id);

    if (error) {
      throw error;
    }
  }

  mergeRecords(existing, newRecord) {
    const merged = { ...existing };

    // Update with non-null values from new record
    Object.keys(newRecord).forEach(key => {
      if (newRecord[key] !== null && newRecord[key] !== undefined) {
        if (key === 'aliases' && Array.isArray(existing[key]) && Array.isArray(newRecord[key])) {
          merged[key] = [...new Set([...existing[key], ...newRecord[key]])];
        } else if (key === 'sources' && Array.isArray(existing[key]) && Array.isArray(newRecord[key])) {
          merged[key] = [...new Set([...existing[key], ...newRecord[key]])];
        } else if (!existing[key] || newRecord.updated_at > existing.updated_at) {
          merged[key] = newRecord[key];
        }
      }
    });

    merged.updated_at = new Date().toISOString();
    return merged;
  }

  // Utility methods
  normalizeCompanyName(name) {
    return name
      .trim()
      .replace(/\b(Inc|LLC|Ltd|Corp|Corporation|Company|Co)\b\.?/gi, '')
      .replace(/\s+/g, ' ')
      .trim();
  }

  normalizeIndustryName(industry) {
    const industryMap = {
      'healthcare': 'Healthcare',
      'health care': 'Healthcare',
      'medical': 'Healthcare',
      'finance': 'Financial Services',
      'banking': 'Financial Services',
      'fintech': 'Financial Services',
      'education': 'Education',
      'school': 'Education',
      'university': 'Education',
      'government': 'Government',
      'public sector': 'Government',
      'retail': 'Retail',
      'e-commerce': 'Retail',
      'technology': 'Technology',
      'tech': 'Technology',
      'software': 'Technology'
    };

    return industryMap[industry.toLowerCase()] || industry;
  }

  normalizeCountryName(country) {
    const countryMap = {
      'US': 'United States',
      'USA': 'United States',
      'UK': 'United Kingdom',
      'UAE': 'United Arab Emirates'
    };

    return countryMap[country] || country;
  }

  normalizeDate(dateString) {
    try {
      return new Date(dateString).toISOString().split('T')[0];
    } catch (error) {
      return null;
    }
  }

  parseDate(dateString) {
    return this.normalizeDate(dateString);
  }

  generateDeduplicationHash(record) {
    const hashFields = [
      record.company_name,
      record.campaign_name,
      record.threat_actor,
      record.source_url
    ].filter(field => field).join('|').toLowerCase();

    return Buffer.from(hashFields).toString('base64').substring(0, 32);
  }

  extractThreatActors(text) {
    const knownGroups = [
      'REvil', 'Conti', 'LockBit', 'BlackCat', 'Hive', 'Ryuk', 'Maze',
      'DarkSide', 'BlackMatter', 'Cuba', 'AvosLocker', 'RansomExx',
      'Clop', 'Babuk', 'DoppelPaymer', 'Netwalker', 'Sodinokibi'
    ];

    const found = [];
    knownGroups.forEach(group => {
      if (text.toLowerCase().includes(group.toLowerCase())) {
        found.push(group);
      }
    });

    return found;
  }

  extractIOCs(text) {
    const iocs = [];
    
    // IP addresses
    const ipRegex = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
    const ips = text.match(ipRegex) || [];
    ips.forEach(ip => iocs.push({ type: 'ip', value: ip }));

    // Domain names
    const domainRegex = /\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,}\b/gi;
    const domains = text.match(domainRegex) || [];
    domains.forEach(domain => iocs.push({ type: 'domain', value: domain }));

    // File hashes (MD5, SHA1, SHA256)
    const hashRegex = /\b[a-f0-9]{32,64}\b/gi;
    const hashes = text.match(hashRegex) || [];
    hashes.forEach(hash => {
      const type = hash.length === 32 ? 'md5' : 
                   hash.length === 40 ? 'sha1' : 'sha256';
      iocs.push({ type, value: hash });
    });

    return iocs;
  }

  extractSeverityFromTitle(title) {
    const titleLower = title.toLowerCase();
    if (titleLower.includes('critical')) return 'critical';
    if (titleLower.includes('high')) return 'high';
    if (titleLower.includes('medium') || titleLower.includes('moderate')) return 'medium';
    if (titleLower.includes('low')) return 'low';
    return 'unknown';
  }

  async exportAggregationReport() {
    const report = {
      timestamp: new Date().toISOString(),
      sources: Array.from(this.sources.entries()).map(([id, source]) => ({
        id,
        name: source.name,
        enabled: source.enabled,
        type: source.type,
        frequency: source.frequency
      })),
      statistics: await this.getAggregationStatistics()
    };

    const reportPath = join(__dirname, '../../reports/aggregation-report.json');
    writeFileSync(reportPath, JSON.stringify(report, null, 2));
    
    console.log(`📄 Aggregation report saved: ${reportPath}`);
    return report;
  }

  async getAggregationStatistics() {
    const stats = {};

    const tables = ['victims', 'campaigns', 'threat_actors', 'iocs'];
    
    for (const table of tables) {
      const { count, error } = await this.supabase
        .from(table)
        .select('*', { count: 'exact', head: true });

      stats[table] = error ? 0 : count;
    }

    return stats;
  }
}