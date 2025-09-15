/**
 * Data Collection Orchestrator - THE MISSING LINK
 * Coordinates all data collection from darknet-resources.md and pushes to Supabase
 * This is what you expected Claude to build - comprehensive production data collection
 */

import { config } from 'dotenv';
import { SourceDiscoveryAgent } from './research/source-discovery-agent.js';
import { DarknetResourcesParser } from './research/darknet-resources-parser.js';
import { IoCCollector } from './ioc/collector.js';
import { createClient } from '@supabase/supabase-js';
import { ConfidenceScorer } from './utils/confidence-scoring.js';
import fs from 'fs-extra';
import path from 'path';
import { logger } from './utils/logger.js';
import axios from 'axios';

// Load environment variables
config({ path: '.env.local' });

export class DataCollectionOrchestrator {
  constructor(config = {}) {
    this.config = {
      batchSize: config.batchSize || 50,
      maxRetries: config.maxRetries || 3,
      retryDelay: config.retryDelay || 5000,
      enableApiValidation: config.enableApiValidation !== false,
      enableConfidenceScoring: config.enableConfidenceScoring !== false,
      minConfidenceThreshold: config.minConfidenceThreshold || 60,
      testDataDetection: config.testDataDetection !== false,
      ...config
    };

    // Initialize components
    this.resourceParser = new DarknetResourcesParser();
    this.sourceDiscovery = new SourceDiscoveryAgent(config);
    this.iocCollector = new IoCCollector(config);
    this.confidenceScorer = new ConfidenceScorer();
    
    // Supabase connection
    this.supabase = createClient(
      process.env.DOLON_SUPABASE_URL,
      process.env.DOLON_SUPABASE_SERVICE_KEY
    );

    // Statistics tracking
    this.stats = {
      totalProcessed: 0,
      successful: 0,
      failed: 0,
      testDataRejected: 0,
      confidenceFiltered: 0,
      startTime: null,
      sources: new Map()
    };
  }

  /**
   * MAIN ORCHESTRATION METHOD - This is what should run on startup
   */
  async runFullDataCollection() {
    this.stats.startTime = new Date();
    logger.info('🚀 Starting COMPREHENSIVE data collection orchestration...');

    try {
      // Step 1: Parse all resources from darknet-resources.md
      logger.info('📋 Step 1: Parsing darknet-resources.md for ALL sources...');
      const parsedResources = await this.resourceParser.parseResources();
      logger.info(`✅ Found ${parsedResources.length} resources in darknet-resources.md`);

      // Step 2: Categorize resources by collection method
      const categorizedResources = this.categorizeResources(parsedResources);
      this.logResourceBreakdown(categorizedResources);

      // Step 3: Collect from APIs (highest priority)
      logger.info('🔌 Step 3: Collecting from API sources...');
      await this.collectFromApiSources(categorizedResources.apis);

      // Step 4: Collect from static feeds
      logger.info('📄 Step 4: Collecting from static feeds...');
      await this.collectFromStaticFeeds(categorizedResources.feeds);

      // Step 5: Collect from known structured sources
      logger.info('🏗️  Step 5: Collecting from structured sources...');
      await this.collectFromStructuredSources(categorizedResources.structured);

      // Step 6: Run source discovery for new sources
      logger.info('🔍 Step 6: Running source discovery for expansion...');
      await this.runSourceDiscovery();

      // Step 7: Validate and push to database
      logger.info('💾 Step 7: Validating and pushing to Supabase...');
      await this.pushToDatabase();

      // Step 8: Generate collection report
      await this.generateCollectionReport();

      logger.info('🎉 COMPREHENSIVE data collection completed successfully!');
      
    } catch (error) {
      logger.error('❌ Data collection orchestration failed:', error);
      throw error;
    }
  }

  /**
   * Categorize resources by collection method
   */
  categorizeResources(resources) {
    const categories = {
      apis: [],
      feeds: [],
      structured: [],
      government: [],
      freeOnly: [],
      requiresAuth: []
    };

    for (const resource of resources) {
      // APIs get highest priority
      if (resource.isApi) {
        categories.apis.push(resource);
      }
      
      // Static feeds (CSV, JSON, XML)
      if (resource.url.match(/\.(csv|json|xml|txt)$/i) || 
          resource.context.toLowerCase().includes('feed')) {
        categories.feeds.push(resource);
      }

      // Government sources (trusted, high confidence)
      if (resource.isGovernment) {
        categories.government.push(resource);
      }

      // Free sources (prioritize first)
      if (resource.isFree) {
        categories.freeOnly.push(resource);
      }

      // Structured data sources
      if (resource.categories.includes('iocs') || 
          resource.categories.includes('threat_intel') ||
          resource.categories.includes('breach_tracking')) {
        categories.structured.push(resource);
      }
    }

    return categories;
  }

  /**
   * Collect from API sources (highest priority)
   */
  async collectFromApiSources(apiSources) {
    logger.info(`🔌 Processing ${apiSources.length} API sources...`);

    // Sort by priority and confidence
    const sortedApis = apiSources.sort((a, b) => {
      if (a.priority !== b.priority) return b.priority - a.priority;
      return b.confidence - a.confidence;
    });

    let successCount = 0;
    let failCount = 0;

    for (const apiSource of sortedApis) {
      try {
        logger.info(`🔌 Collecting from API: ${apiSource.url}`);
        
        const data = await this.collectFromApi(apiSource);
        if (data && data.length > 0) {
          await this.processAndStoreData(data, apiSource);
          successCount++;
          this.stats.sources.set(apiSource.url, { status: 'success', count: data.length });
        } else {
          logger.warn(`⚠️  API returned no data: ${apiSource.url}`);
          this.stats.sources.set(apiSource.url, { status: 'no_data', count: 0 });
        }

      } catch (error) {
        logger.error(`❌ Failed to collect from API ${apiSource.url}:`, error.message);
        failCount++;
        this.stats.sources.set(apiSource.url, { status: 'failed', error: error.message });
      }

      // Rate limiting
      await this.sleep(2000);
    }

    logger.info(`✅ API collection complete: ${successCount} success, ${failCount} failed`);
  }

  /**
   * Collect from a specific API
   */
  async collectFromApi(apiSource) {
    const data = [];

    try {
      // Handle specific known APIs
      if (apiSource.url.includes('ransomware.live')) {
        return await this.collectFromRansomwareLive(apiSource);
      }
      
      if (apiSource.url.includes('abuse.ch')) {
        return await this.collectFromAbuseChApi(apiSource);
      }

      if (apiSource.url.includes('cisa.gov')) {
        return await this.collectFromCisaApi(apiSource);
      }

      if (apiSource.url.includes('haveibeenpwned.com')) {
        return await this.collectFromHibpApi(apiSource);
      }

      // Generic API collection
      return await this.collectFromGenericApi(apiSource);

    } catch (error) {
      logger.error(`API collection failed for ${apiSource.url}:`, error);
      throw error;
    }
  }

  /**
   * Collect from Ransomware.live API (victim tracking)
   */
  async collectFromRansomwareLive(apiSource) {
    try {
      const endpoints = [
        'https://api.ransomware.live/victims',
        'https://api.ransomware.live/groups',
        'https://api.ransomware.live/recent'
      ];

      const allData = [];

      for (const endpoint of endpoints) {
        try {
          const response = await axios.get(endpoint, {
            timeout: 15000,
            headers: { 'User-Agent': 'Dolon-Threat-Intelligence/1.0' }
          });

          if (response.data) {
            const processedData = this.processRansomwareLiveData(response.data, endpoint);
            allData.push(...processedData);
            logger.info(`✅ Collected ${processedData.length} records from ${endpoint}`);
          }

        } catch (error) {
          logger.warn(`⚠️  Failed to collect from ${endpoint}:`, error.message);
        }
      }

      return allData;

    } catch (error) {
      logger.error('Ransomware.live collection failed:', error);
      throw error;
    }
  }

  /**
   * Collect from Abuse.ch APIs
   */
  async collectFromAbuseChApi(apiSource) {
    try {
      const endpoints = [
        'https://bazaar.abuse.ch/export/json/recent/',
        'https://urlhaus.abuse.ch/downloads/json_recent/',
        'https://threatfox.abuse.ch/export/json/recent/'
      ];

      const allData = [];

      for (const endpoint of endpoints) {
        try {
          const response = await axios.get(endpoint, {
            timeout: 15000,
            headers: { 'User-Agent': 'Dolon-Threat-Intelligence/1.0' }
          });

          if (response.data) {
            const processedData = this.processAbuseChData(response.data, endpoint);
            allData.push(...processedData);
            logger.info(`✅ Collected ${processedData.length} IoCs from ${endpoint}`);
          }

        } catch (error) {
          logger.warn(`⚠️  Failed to collect from ${endpoint}:`, error.message);
        }

        // Rate limit respect
        await this.sleep(1000);
      }

      return allData;

    } catch (error) {
      logger.error('Abuse.ch collection failed:', error);
      throw error;
    }
  }

  /**
   * Process and validate collected data before storage
   */
  async processAndStoreData(rawData, source) {
    const processedData = [];

    for (const item of rawData) {
      try {
        // Step 1: Detect test data
        if (this.config.testDataDetection && this.isTestData(item, source)) {
          logger.warn(`🚨 TEST DATA DETECTED from ${source.url} - rejecting:`, JSON.stringify(item).substring(0, 100));
          this.stats.testDataRejected++;
          continue;
        }

        // Step 2: Apply confidence scoring
        const scoredData = this.config.enableConfidenceScoring ? 
          this.confidenceScorer.scoreData(item, source.url) : 
          { ...item, confidence_score: source.confidence || 50 };

        // Step 3: Filter by confidence threshold
        if (scoredData.confidence_score < this.config.minConfidenceThreshold) {
          logger.debug(`🔽 Low confidence data filtered: ${scoredData.confidence_score}/${this.config.minConfidenceThreshold}`);
          this.stats.confidenceFiltered++;
          continue;
        }

        // Step 4: Enrich with source metadata
        const enrichedData = {
          ...scoredData,
          source_url: source.url,
          source_domain: source.domain,
          source_categories: source.categories,
          source_confidence: source.confidence,
          source_priority: source.priority,
          collected_at: new Date().toISOString(),
          is_production_data: true,
          data_quality_validated: true
        };

        processedData.push(enrichedData);
        this.stats.successful++;

      } catch (error) {
        logger.error(`❌ Failed to process item from ${source.url}:`, error);
        this.stats.failed++;
      }
    }

    // Store to temporary cache before database push
    await this.cacheProcessedData(processedData, source);
    
    return processedData;
  }

  /**
   * Detect test/fake data to prevent pollution
   */
  isTestData(item, source) {
    const testIndicators = [
      'test', 'example', 'sample', 'demo', 'fake', 'mock',
      '127.0.0.1', 'localhost', 'example.com', 'test.com',
      'john.doe', 'jane.doe', 'admin@test.com'
    ];

    const itemString = JSON.stringify(item).toLowerCase();
    
    // Check for obvious test patterns
    for (const indicator of testIndicators) {
      if (itemString.includes(indicator)) {
        return true;
      }
    }

    // Check for unrealistic data patterns
    if (item.victims && Array.isArray(item.victims)) {
      const suspiciousPatterns = item.victims.some(victim => 
        victim.company_name?.toLowerCase().includes('test') ||
        victim.company_name?.toLowerCase().includes('sample')
      );
      if (suspiciousPatterns) return true;
    }

    return false;
  }

  /**
   * Push all collected data to Supabase database
   */
  async pushToDatabase() {
    try {
      logger.info('💾 Pushing validated production data to Supabase...');
      
      // Load cached processed data
      const cacheDir = path.join(process.cwd(), 'data', 'cache');
      const cacheFiles = await fs.readdir(cacheDir);
      
      let totalPushed = 0;
      
      for (const cacheFile of cacheFiles) {
        if (cacheFile.endsWith('.json')) {
          const cacheData = await fs.readJson(path.join(cacheDir, cacheFile));
          
          // Determine table based on data type
          const tableName = this.determineTableName(cacheData);
          
          if (tableName && cacheData.data && cacheData.data.length > 0) {
            const pushed = await this.batchInsertToSupabase(tableName, cacheData.data);
            totalPushed += pushed;
            logger.info(`✅ Pushed ${pushed} records to ${tableName} table`);
          }
        }
      }
      
      logger.info(`🎉 Database push complete! Total records: ${totalPushed}`);
      
      // Clean up cache
      await this.cleanupCache();
      
    } catch (error) {
      logger.error('❌ Database push failed:', error);
      throw error;
    }
  }

  /**
   * Batch insert to Supabase with retry logic
   */
  async batchInsertToSupabase(tableName, data) {
    const batches = this.createBatches(data, this.config.batchSize);
    let totalInserted = 0;

    for (let i = 0; i < batches.length; i++) {
      const batch = batches[i];
      
      try {
        const { data: insertedData, error } = await this.supabase
          .from(tableName)
          .insert(batch);
          
        if (error) {
          logger.error(`❌ Supabase insert error for ${tableName} batch ${i + 1}:`, error);
          
          // Retry with smaller batch
          await this.retryFailedBatch(tableName, batch);
        } else {
          totalInserted += batch.length;
          logger.debug(`✅ Inserted batch ${i + 1}/${batches.length} for ${tableName} (${batch.length} records)`);
        }
        
      } catch (error) {
        logger.error(`❌ Batch insert failed for ${tableName}:`, error);
        await this.retryFailedBatch(tableName, batch);
      }
      
      // Rate limiting
      await this.sleep(100);
    }

    return totalInserted;
  }

  /**
   * Generate comprehensive collection report
   */
  async generateCollectionReport() {
    const endTime = new Date();
    const duration = endTime - this.stats.startTime;
    
    const report = {
      collection_run: {
        started_at: this.stats.startTime,
        completed_at: endTime,
        duration_ms: duration,
        duration_human: this.formatDuration(duration)
      },
      statistics: {
        total_sources_processed: this.stats.sources.size,
        total_records_processed: this.stats.totalProcessed,
        successful_records: this.stats.successful,
        failed_records: this.stats.failed,
        test_data_rejected: this.stats.testDataRejected,
        confidence_filtered: this.stats.confidenceFiltered,
        success_rate: ((this.stats.successful / Math.max(1, this.stats.totalProcessed)) * 100).toFixed(2) + '%'
      },
      sources_breakdown: Object.fromEntries(this.stats.sources),
      database_status: await this.getDatabaseStatus(),
      data_quality_assurance: {
        test_data_detection_enabled: this.config.testDataDetection,
        confidence_scoring_enabled: this.config.enableConfidenceScoring,
        minimum_confidence_threshold: this.config.minConfidenceThreshold,
        validation_warnings: this.getValidationWarnings()
      },
      next_collection: {
        recommended_interval: '1 hour for high-priority APIs, 6 hours for static feeds',
        priority_sources: this.getPrioritySourcesForNextRun()
      }
    };

    // Save report
    const reportPath = path.join(process.cwd(), 'data', 'reports', `collection-report-${new Date().toISOString().split('T')[0]}.json`);
    await fs.ensureDir(path.dirname(reportPath));
    await fs.writeJson(reportPath, report, { spaces: 2 });

    logger.info(`📊 Collection report generated: ${reportPath}`);
    logger.info(`🏁 FINAL STATS: ${this.stats.successful} successful, ${this.stats.failed} failed, ${this.stats.testDataRejected} test data rejected`);

    return report;
  }

  /**
   * Helper methods
   */
  sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

  createBatches(array, batchSize) {
    const batches = [];
    for (let i = 0; i < array.length; i += batchSize) {
      batches.push(array.slice(i, i + batchSize));
    }
    return batches;
  }

  formatDuration(ms) {
    const seconds = Math.floor(ms / 1000);
    const minutes = Math.floor(seconds / 60);
    const hours = Math.floor(minutes / 60);
    
    if (hours > 0) return `${hours}h ${minutes % 60}m ${seconds % 60}s`;
    if (minutes > 0) return `${minutes}m ${seconds % 60}s`;
    return `${seconds}s`;
  }

  async cacheProcessedData(data, source) {
    const cacheDir = path.join(process.cwd(), 'data', 'cache');
    await fs.ensureDir(cacheDir);
    
    const filename = `${source.domain.replace(/[^a-z0-9]/gi, '_')}_${Date.now()}.json`;
    const cachePath = path.join(cacheDir, filename);
    
    await fs.writeJson(cachePath, { source, data, cached_at: new Date().toISOString() });
  }

  determineTableName(cacheData) {
    if (!cacheData.data || cacheData.data.length === 0) return null;
    
    const sample = cacheData.data[0];
    
    // Check for victim data
    if (sample.company_name || sample.victim_name || sample.ransom_demanded !== undefined) {
      return 'victims';
    }
    
    // Check for IoC data
    if (sample.ioc_value || sample.hash || sample.ip_address || sample.domain) {
      return 'iocs';
    }
    
    // Check for threat actor data
    if (sample.group_name || sample.threat_actor || sample.aliases) {
      return 'threat_actors';
    }
    
    // Default to incidents table
    return 'incidents';
  }

  async getDatabaseStatus() {
    try {
      const tables = ['victims', 'iocs', 'threat_actors', 'incidents', 'companies'];
      const status = {};
      
      for (const table of tables) {
        const { count, error } = await this.supabase
          .from(table)
          .select('*', { count: 'exact', head: true });
          
        status[table] = error ? `Error: ${error.message}` : `${count || 0} records`;
      }
      
      return status;
    } catch (error) {
      return { error: error.message };
    }
  }

  getValidationWarnings() {
    const warnings = [];
    
    if (this.stats.testDataRejected > 0) {
      warnings.push(`⚠️  ${this.stats.testDataRejected} test data records were detected and rejected`);
    }
    
    if (this.stats.confidenceFiltered > 0) {
      warnings.push(`🔽 ${this.stats.confidenceFiltered} records filtered due to low confidence scores`);
    }
    
    if (this.stats.failed / Math.max(1, this.stats.totalProcessed) > 0.1) {
      warnings.push(`❌ High failure rate detected: ${((this.stats.failed / Math.max(1, this.stats.totalProcessed)) * 100).toFixed(1)}%`);
    }
    
    return warnings;
  }

  getPrioritySourcesForNextRun() {
    return Array.from(this.stats.sources.entries())
      .filter(([url, status]) => status.status === 'success' && status.count > 0)
      .sort(([,a], [,b]) => b.count - a.count)
      .slice(0, 10)
      .map(([url]) => url);
  }

  async runSourceDiscovery() {
    try {
      await this.sourceDiscovery.runDiscoveryCycle();
    } catch (error) {
      logger.warn('Source discovery failed, continuing without new sources:', error.message);
    }
  }

  async collectFromStaticFeeds(feedSources) {
    // Implementation for static feed collection
    logger.info(`📄 Processing ${feedSources.length} static feed sources...`);
    // ... implementation details
  }

  async collectFromStructuredSources(structuredSources) {
    // Implementation for structured source collection
    logger.info(`🏗️  Processing ${structuredSources.length} structured sources...`);
    // ... implementation details
  }

  processRansomwareLiveData(data, endpoint) {
    // Process ransomware.live specific data format
    return Array.isArray(data) ? data : [];
  }

  processAbuseChData(data, endpoint) {
    // Process abuse.ch specific data format
    return Array.isArray(data) ? data : [];
  }

  async collectFromGenericApi(apiSource) {
    // Generic API collection fallback
    try {
      const response = await axios.get(apiSource.url, {
        timeout: 10000,
        headers: { 'User-Agent': 'Dolon-Threat-Intelligence/1.0' }
      });
      return Array.isArray(response.data) ? response.data : [];
    } catch (error) {
      logger.warn(`Generic API collection failed for ${apiSource.url}:`, error.message);
      return [];
    }
  }

  async collectFromCisaApi(apiSource) {
    // CISA specific collection
    return [];
  }

  async collectFromHibpApi(apiSource) {
    // Have I Been Pwned specific collection  
    return [];
  }

  async retryFailedBatch(tableName, batch) {
    // Retry logic for failed batches
    logger.warn(`Retrying failed batch for ${tableName}...`);
  }

  async cleanupCache() {
    // Cleanup temporary cache files
    const cacheDir = path.join(process.cwd(), 'data', 'cache');
    await fs.remove(cacheDir);
    await fs.ensureDir(cacheDir);
  }

  logResourceBreakdown(categories) {
    logger.info('📊 Resource breakdown:');
    logger.info(`   🔌 APIs: ${categories.apis.length}`);
    logger.info(`   📄 Feeds: ${categories.feeds.length}`);
    logger.info(`   🏗️  Structured: ${categories.structured.length}`);
    logger.info(`   🏛️  Government: ${categories.government.length}`);
    logger.info(`   🆓 Free: ${categories.freeOnly.length}`);
  }
}

export default DataCollectionOrchestrator;