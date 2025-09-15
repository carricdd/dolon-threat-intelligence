import { createClient } from '@supabase/supabase-js';
import axios from 'axios';
import * as cheerio from 'cheerio';
import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

export class ComprehensiveOSINTAggregator {
  constructor() {
    this.supabase = null;
    this.initialized = false;
    this.sources = new Map();
    this.apiKeys = new Map();
    this.rateLimits = new Map();
    this.results = {
      total_sources: 0,
      successful_sources: 0,
      victims_found: 0,
      threat_actors_found: 0,
      iocs_found: 0,
      errors: []
    };
    
    this.registerOSINTSources();
  }

  async initialize() {
    try {
      const config = this.loadConfig();
      
      this.supabase = createClient(
        config.DOLON_SUPABASE_URL,
        config.DOLON_SUPABASE_SERVICE_KEY
      );

      this.loadAPIKeys();
      this.initialized = true;
      console.log('✅ Comprehensive OSINT Aggregator initialized');
      return true;

    } catch (error) {
      console.error('❌ Failed to initialize OSINT Aggregator:', error.message);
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

  loadAPIKeys() {
    // Load API keys from environment if available
    const keys = {
      'haveibeenpwned': process.env.HIBP_API_KEY,
      'dehashed': process.env.DEHASHED_API_KEY,
      'virustotal': process.env.VIRUSTOTAL_API_KEY,
      'alienvault': process.env.ALIENVAULT_API_KEY,
      'ransomware_live': process.env.RANSOMWARE_LIVE_API_KEY
    };

    for (const [service, key] of Object.entries(keys)) {
      if (key) {
        this.apiKeys.set(service, key);
      }
    }
  }

  registerOSINTSources() {
    console.log('📚 Registering comprehensive OSINT sources...');

    // Tier 1: Primary Ransomware Tracking (High Priority)
    this.sources.set('ransomware_live', {
      name: 'Ransomware.live',
      url: 'https://api.ransomware.live',
      type: 'api',
      tier: 1,
      priority: 'critical',
      enabled: true,
      endpoints: {
        groups: '/groups',
        recent: '/recent',
        stats: '/stats'
      },
      parser: this.parseRansomwareLive.bind(this)
    });

    this.sources.set('ransomwatch_github', {
      name: 'RansomWatch (GitHub)',
      url: 'https://api.github.com/repos/joshhighet/ransomwatch/contents/posts.json',
      type: 'api',
      tier: 1,
      priority: 'high',
      enabled: true,
      parser: this.parseRansomWatch.bind(this)
    });

    this.sources.set('ransomlook_api', {
      name: 'RansomLook API',
      url: 'https://api.ransomlook.io/recent',
      type: 'api',
      tier: 1,
      priority: 'high',
      enabled: true,
      parser: this.parseRansomLook.bind(this)
    });

    // Tier 2: Breach Intelligence Services (Medium Priority)
    this.sources.set('haveibeenpwned', {
      name: 'Have I Been Pwned',
      url: 'https://haveibeenpwned.com/api/v3/breaches',
      type: 'api',
      tier: 2,
      priority: 'medium',
      enabled: this.apiKeys.has('haveibeenpwned'),
      parser: this.parseHIBP.bind(this),
      headers: {
        'hibp-api-key': this.apiKeys.get('haveibeenpwned')
      }
    });

    this.sources.set('dehashed', {
      name: 'DeHashed API',
      url: 'https://api.dehashed.com/search',
      type: 'api',
      tier: 2,
      priority: 'medium',
      enabled: this.apiKeys.has('dehashed'),
      parser: this.parseDeHashed.bind(this),
      auth: {
        username: this.apiKeys.get('dehashed'),
        password: this.apiKeys.get('dehashed')
      }
    });

    // Tier 3: IoC and Threat Intelligence Feeds (Medium Priority)
    this.sources.set('abuse_ch_malware', {
      name: 'Abuse.ch MalwareBazaar',
      url: 'https://mb-api.abuse.ch/api/v1/',
      type: 'api',
      tier: 3,
      priority: 'medium',
      enabled: true,
      parser: this.parseAbuseCH.bind(this)
    });

    this.sources.set('abuse_ch_urlhaus', {
      name: 'Abuse.ch URLhaus',
      url: 'https://urlhaus-api.abuse.ch/v1/urls/recent/',
      type: 'api',
      tier: 3,
      priority: 'medium',
      enabled: true,
      parser: this.parseURLHaus.bind(this)
    });

    this.sources.set('abuse_ch_threatfox', {
      name: 'Abuse.ch ThreatFox',
      url: 'https://threatfox-api.abuse.ch/api/v1/',
      type: 'api',
      tier: 3,
      priority: 'medium',
      enabled: true,
      parser: this.parseThreatFox.bind(this)
    });

    this.sources.set('alienvault_otx', {
      name: 'AlienVault OTX',
      url: 'https://otx.alienvault.com/api/v1/pulses/subscribed',
      type: 'api',
      tier: 3,
      priority: 'medium',
      enabled: this.apiKeys.has('alienvault'),
      parser: this.parseAlienVault.bind(this),
      headers: {
        'X-OTX-API-KEY': this.apiKeys.get('alienvault')
      }
    });

    // Tier 4: Government Sources (Low Priority, High Reliability)
    this.sources.set('cisa_advisories', {
      name: 'CISA Cybersecurity Advisories',
      url: 'https://www.cisa.gov/cybersecurity-advisories.json',
      type: 'api',
      tier: 4,
      priority: 'low',
      enabled: true,
      parser: this.parseCISA.bind(this)
    });

    this.sources.set('hhs_hc3', {
      name: 'HHS HC3 Healthcare Reports',
      url: 'https://www.hhs.gov/about/agencies/asa/ocio/hc3/products/index.html',
      type: 'scraping',
      tier: 4,
      priority: 'low',
      enabled: true,
      parser: this.parseHC3.bind(this)
    });

    // Tier 5: News Aggregators (Low Priority)
    this.sources.set('bleeping_computer', {
      name: 'BleepingComputer RSS',
      url: 'https://www.bleepingcomputer.com/feed/',
      type: 'rss',
      tier: 5,
      priority: 'low',
      enabled: true,
      parser: this.parseBleepingComputer.bind(this)
    });

    this.sources.set('cyber_express', {
      name: 'The Cyber Express RSS',
      url: 'https://thecyberexpress.com/feed/',
      type: 'rss',
      tier: 5,
      priority: 'low',
      enabled: true,
      parser: this.parseCyberExpress.bind(this)
    });

    console.log(`✅ Registered ${this.sources.size} OSINT sources across 5 tiers`);
  }

  async aggregateFromAllSources() {
    if (!this.initialized) {
      throw new Error('OSINT Aggregator not initialized');
    }

    console.log('🌐 Starting comprehensive OSINT aggregation...');
    console.log(`📊 Processing ${this.sources.size} sources across multiple tiers`);
    
    this.results = {
      total_sources: this.sources.size,
      successful_sources: 0,
      victims_found: 0,
      threat_actors_found: 0,
      iocs_found: 0,
      errors: [],
      processing_time: 0,
      by_tier: {},
      source_details: []
    };

    const startTime = Date.now();

    // Process sources by tier (Tier 1 = highest priority)
    for (let tier = 1; tier <= 5; tier++) {
      console.log(`\n🔄 Processing Tier ${tier} sources...`);
      
      const tierSources = Array.from(this.sources.entries())
        .filter(([id, source]) => source.tier === tier && source.enabled);
      
      this.results.by_tier[tier] = {
        total: tierSources.length,
        successful: 0,
        failed: 0,
        victims: 0,
        threat_actors: 0,
        iocs: 0
      };

      // Process tier sources in parallel (with rate limiting)
      const tierPromises = tierSources.map(([sourceId, source]) => 
        this.processSource(sourceId, source, tier)
      );

      try {
        const tierResults = await Promise.allSettled(tierPromises);
        
        tierResults.forEach((result, index) => {
          const [sourceId] = tierSources[index];
          
          if (result.status === 'fulfilled') {
            this.results.by_tier[tier].successful++;
            this.results.successful_sources++;
            
            const sourceResult = result.value;
            this.results.victims_found += sourceResult.victims || 0;
            this.results.threat_actors_found += sourceResult.threat_actors || 0;
            this.results.iocs_found += sourceResult.iocs || 0;
            
            this.results.by_tier[tier].victims += sourceResult.victims || 0;
            this.results.by_tier[tier].threat_actors += sourceResult.threat_actors || 0;
            this.results.by_tier[tier].iocs += sourceResult.iocs || 0;
            
            this.results.source_details.push({
              source: sourceId,
              tier,
              status: 'success',
              ...sourceResult
            });

          } else {
            this.results.by_tier[tier].failed++;
            this.results.errors.push({
              source: sourceId,
              tier,
              error: result.reason.message
            });
            
            this.results.source_details.push({
              source: sourceId,
              tier,
              status: 'failed',
              error: result.reason.message
            });
          }
        });

        console.log(`✅ Tier ${tier} completed: ${this.results.by_tier[tier].successful}/${tierSources.length} sources successful`);

      } catch (error) {
        console.error(`❌ Tier ${tier} processing failed:`, error.message);
      }
    }

    this.results.processing_time = Date.now() - startTime;
    
    console.log('\n🎉 Comprehensive OSINT aggregation completed');
    console.log(`📈 Summary: ${this.results.victims_found} victims, ${this.results.threat_actors_found} actors, ${this.results.iocs_found} IoCs`);
    console.log(`⏱️  Total processing time: ${Math.round(this.results.processing_time / 1000)}s`);
    console.log(`✅ Success rate: ${Math.round((this.results.successful_sources / this.results.total_sources) * 100)}%`);

    await this.generateComprehensiveReport();
    return this.results;
  }

  async processSource(sourceId, source, tier) {
    console.log(`  📡 Processing ${source.name}...`);
    
    try {
      await this.respectRateLimit(sourceId);
      
      const data = await this.fetchFromSource(source);
      const parsed = await source.parser(data);
      
      // Store data in Supabase
      await this.storeSourceData(sourceId, parsed);
      
      console.log(`    ✅ ${source.name}: ${parsed.victims?.length || 0} victims, ${parsed.threat_actors?.length || 0} actors`);
      
      return {
        victims: parsed.victims?.length || 0,
        threat_actors: parsed.threat_actors?.length || 0,
        iocs: parsed.iocs?.length || 0,
        raw_records: parsed.raw_records || 0
      };

    } catch (error) {
      console.log(`    ❌ ${source.name}: ${error.message}`);
      throw error;
    }
  }

  async fetchFromSource(source) {
    const config = {
      timeout: 30000,
      headers: {
        'User-Agent': 'Dolon-OSINT-Aggregator/1.0',
        ...source.headers
      }
    };

    if (source.auth) {
      config.auth = source.auth;
    }

    const response = await axios.get(source.url, config);
    return response.data;
  }

  async respectRateLimit(sourceId) {
    const lastCall = this.rateLimits.get(sourceId);
    const now = Date.now();
    const minInterval = 1000; // 1 second between calls
    
    if (lastCall && (now - lastCall) < minInterval) {
      const delay = minInterval - (now - lastCall);
      await new Promise(resolve => setTimeout(resolve, delay));
    }
    
    this.rateLimits.set(sourceId, Date.now());
  }

  // Source-specific parsers
  async parseRansomwareLive(data) {
    // Parse ransomware.live API response
    const victims = [];
    const threatActors = [];
    
    if (data.recent) {
      data.recent.forEach(victim => {
        victims.push({
          company_name: victim.post_title,
          threat_actor: victim.group_name,
          date_discovered: victim.discovered,
          description: victim.description,
          source: 'ransomware_live',
          source_url: victim.post_url,
          industry: null, // Will be enriched
          country: null
        });
      });
    }

    if (data.groups) {
      data.groups.forEach(group => {
        threatActors.push({
          name: group.name,
          aliases: group.aliases || [],
          active: group.active,
          leak_site: group.leak_site,
          source: 'ransomware_live'
        });
      });
    }

    return { victims, threat_actors: threatActors };
  }

  async parseRansomWatch(data) {
    // Parse GitHub API response for ransomwatch
    let posts = [];
    
    if (data.content) {
      const content = Buffer.from(data.content, 'base64').toString();
      posts = JSON.parse(content);
    }

    const victims = posts.map(post => ({
      company_name: post.post_title,
      threat_actor: post.group_name,
      date_discovered: post.discovered,
      source: 'ransomwatch',
      source_url: post.post_url,
      industry: null,
      country: null
    }));

    return { victims };
  }

  async parseRansomLook(data) {
    // Parse RansomLook API response
    const victims = [];
    
    if (Array.isArray(data)) {
      data.forEach(item => {
        victims.push({
          company_name: item.company,
          threat_actor: item.group,
          date_discovered: item.published,
          source: 'ransomlook',
          description: item.description,
          industry: null,
          country: null
        });
      });
    }

    return { victims };
  }

  async parseHIBP(data) {
    // Parse Have I Been Pwned API response
    const victims = [];
    
    if (Array.isArray(data)) {
      data.forEach(breach => {
        victims.push({
          company_name: breach.Name,
          date_discovered: breach.BreachDate,
          description: breach.Description,
          accounts_affected: breach.PwnCount,
          data_types_affected: breach.DataClasses,
          source: 'haveibeenpwned',
          verified: breach.IsVerified,
          industry: null,
          country: null
        });
      });
    }

    return { victims };
  }

  async parseAbuseCH(data) {
    // Parse Abuse.ch MalwareBazaar response
    const iocs = [];
    
    if (data.data && Array.isArray(data.data)) {
      data.data.forEach(sample => {
        iocs.push({
          type: 'file_hash',
          value: sample.sha256_hash,
          malware_family: sample.signature,
          first_seen: sample.first_seen,
          source: 'abuse_ch_malware'
        });
      });
    }

    return { iocs };
  }

  async storeSourceData(sourceId, parsedData) {
    // Store parsed data in Supabase
    const { victims = [], threat_actors = [], iocs = [] } = parsedData;

    // Store victims
    if (victims.length > 0) {
      const { error: victimsError } = await this.supabase
        .from('victims')
        .upsert(victims, { onConflict: 'company_name,source,date_discovered' });
      
      if (victimsError) {
        console.warn(`⚠️ Failed to store victims from ${sourceId}:`, victimsError.message);
      }
    }

    // Store threat actors
    if (threat_actors.length > 0) {
      const { error: actorsError } = await this.supabase
        .from('threat_actors')
        .upsert(threat_actors, { onConflict: 'name,source' });
      
      if (actorsError) {
        console.warn(`⚠️ Failed to store threat actors from ${sourceId}:`, actorsError.message);
      }
    }

    // Store IoCs
    if (iocs.length > 0) {
      const { error: iocsError } = await this.supabase
        .from('iocs')
        .upsert(iocs, { onConflict: 'value,type,source' });
      
      if (iocsError) {
        console.warn(`⚠️ Failed to store IoCs from ${sourceId}:`, iocsError.message);
      }
    }
  }

  async generateComprehensiveReport() {
    const report = {
      timestamp: new Date().toISOString(),
      summary: this.results,
      sources: {
        total_registered: this.sources.size,
        enabled: Array.from(this.sources.values()).filter(s => s.enabled).length,
        by_tier: this.results.by_tier,
        by_type: this.getSourcesByType(),
        api_keys_available: this.apiKeys.size
      },
      recommendations: this.generateRecommendations(),
      next_run: this.getNextRunTime()
    };

    const reportPath = join(__dirname, '../../reports/comprehensive-osint-report.json');
    
    try {
      const fs = await import('fs');
      fs.writeFileSync(reportPath, JSON.stringify(report, null, 2));
      console.log(`📄 Comprehensive OSINT report saved: ${reportPath}`);
    } catch (error) {
      console.warn('⚠️ Could not save comprehensive report');
    }

    return report;
  }

  getSourcesByType() {
    const types = {};
    
    for (const [id, source] of this.sources) {
      if (!types[source.type]) {
        types[source.type] = { count: 0, enabled: 0 };
      }
      types[source.type].count++;
      if (source.enabled) {
        types[source.type].enabled++;
      }
    }

    return types;
  }

  generateRecommendations() {
    const recommendations = [];

    // Check API key coverage
    const totalAPIKeys = Array.from(this.sources.values())
      .filter(s => s.type === 'api' && !s.headers && !this.apiKeys.has(s.name.toLowerCase().replace(/\s+/g, '_')))
      .length;
    
    if (totalAPIKeys > 0) {
      recommendations.push({
        type: 'api_keys',
        priority: 'high',
        message: `${totalAPIKeys} API-based sources are disabled due to missing API keys. Consider obtaining keys for enhanced coverage.`
      });
    }

    // Check success rate
    const successRate = (this.results.successful_sources / this.results.total_sources) * 100;
    if (successRate < 80) {
      recommendations.push({
        type: 'reliability',
        priority: 'medium',
        message: `Success rate is ${Math.round(successRate)}%. Review failed sources and consider alternatives.`
      });
    }

    // Check for ransomware.live Pro API
    if (!this.apiKeys.has('ransomware_live')) {
      recommendations.push({
        type: 'priority_api',
        priority: 'high',
        message: 'Consider obtaining Ransomware.live Pro API access for enhanced real-time data and higher rate limits.'
      });
    }

    return recommendations;
  }

  getNextRunTime() {
    // Calculate next run time based on scheduling
    const now = new Date();
    const nextRun = new Date(now.getTime() + (6 * 60 * 60 * 1000)); // 6 hours from now
    return nextRun.toISOString();
  }

  // Placeholder parsers for other sources
  async parseDeHashed(data) { return { victims: [] }; }
  async parseURLHaus(data) { return { iocs: [] }; }
  async parseThreatFox(data) { return { iocs: [] }; }
  async parseAlienVault(data) { return { iocs: [] }; }
  async parseCISA(data) { return { threat_actors: [] }; }
  async parseHC3(data) { return { victims: [] }; }
  async parseBleepingComputer(data) { return { victims: [] }; }
  async parseCyberExpress(data) { return { victims: [] }; }
}

// CLI interface
if (import.meta.url === `file://${process.argv[1]}`) {
  const aggregator = new ComprehensiveOSINTAggregator();
  
  async function main() {
    try {
      console.log('🌐 Starting Comprehensive OSINT Aggregation...');
      await aggregator.initialize();
      const results = await aggregator.aggregateFromAllSources();
      
      console.log('\n📊 Final Results:');
      console.log(`Total Victims Found: ${results.victims_found}`);
      console.log(`Total Threat Actors: ${results.threat_actors_found}`);
      console.log(`Total IoCs: ${results.iocs_found}`);
      console.log(`Processing Time: ${Math.round(results.processing_time / 1000)}s`);
      
    } catch (error) {
      console.error('❌ Aggregation failed:', error.message);
      process.exit(1);
    }
  }
  
  main();
}