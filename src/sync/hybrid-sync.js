import { config } from 'dotenv';
import fs from 'fs-extra';
import { SupabaseClient } from '../database/supabase-client.js';
import { OllamaClient } from '../ai/ollama-client.js';
import { logger } from '../utils/logger.js';
import cron from 'node-cron';

// Load environment variables
config({ path: '.env.local' });

export class HybridSync {
  constructor() {
    this.machineId = process.env.MACHINE_ID || 'unknown';
    this.syncEnabled = process.env.SYNC_ENABLED === 'true';
    this.offlineMode = process.env.OFFLINE_MODE === 'true';
    this.cacheDir = 'data/cache';
    this.offlineDir = 'data/offline';
    
    this.supabase = new SupabaseClient();
    this.ollama = new OllamaClient();
    
    this.lastSync = null;
    this.syncInProgress = false;
  }

  async initialize() {
    // Ensure directories exist
    await fs.ensureDir(this.cacheDir);
    await fs.ensureDir(this.offlineDir);
    await fs.ensureDir('data/llm');
    
    // Initialize Supabase (if online)
    if (this.syncEnabled && !this.offlineMode) {
      try {
        await this.supabase.initialize();
        logger.info('Supabase connection established');
      } catch (error) {
        logger.warn('Supabase unavailable - entering offline mode');
        this.offlineMode = true;
      }
    }
    
    // Initialize local LLM
    await this.ollama.initialize();
    
    // Load last sync timestamp
    await this.loadSyncMetadata();
    
    logger.info(`Hybrid sync initialized - Offline: ${this.offlineMode}, Machine: ${this.machineId}`);
  }

  async loadSyncMetadata() {
    const metadataPath = `${this.offlineDir}/sync-metadata.json`;
    
    if (await fs.pathExists(metadataPath)) {
      try {
        const metadata = await fs.readJson(metadataPath);
        this.lastSync = metadata.lastSync;
        logger.info(`Last sync: ${this.lastSync}`);
      } catch (error) {
        logger.warn('Could not load sync metadata');
      }
    }
  }

  async saveSyncMetadata() {
    const metadata = {
      lastSync: this.lastSync,
      machineId: this.machineId,
      syncCount: (await this.getSyncCount()) + 1
    };
    
    await fs.writeJson(`${this.offlineDir}/sync-metadata.json`, metadata);
  }

  async getSyncCount() {
    try {
      const metadata = await fs.readJson(`${this.offlineDir}/sync-metadata.json`);
      return metadata.syncCount || 0;
    } catch {
      return 0;
    }
  }

  // =====================================================
  // CLOUD TO LOCAL SYNC
  // =====================================================

  async syncFromCloud() {
    if (this.offlineMode || !this.syncEnabled) {
      logger.info('Offline mode - skipping cloud sync');
      return;
    }
    
    if (this.syncInProgress) {
      logger.warn('Sync already in progress');
      return;
    }
    
    this.syncInProgress = true;
    logger.info('🔽 Starting cloud to local sync...');
    
    try {
      // Sync threat actors
      const actors = await this.supabase.getThreatActors();
      await this.cacheData('threat-actors', actors);
      
      // Sync victims
      const victims = await this.supabase.getVictims();
      await this.cacheData('victims', victims);
      
      // Sync IOCs
      const iocs = await this.supabase.getIOCs();
      await this.cacheData('iocs', iocs);
      
      // Sync vulnerabilities
      const vulns = await this.supabase.getVulnerabilities();
      await this.cacheData('vulnerabilities', vulns);
      
      // Update local LLM knowledge
      await this.updateLocalKnowledge({
        threatActors: actors,
        victims: victims,
        iocs: iocs,
        vulnerabilities: vulns
      });
      
      this.lastSync = new Date().toISOString();
      await this.saveSyncMetadata();
      
      logger.info(`✅ Cloud sync completed - ${actors.length} actors, ${victims.length} victims, ${iocs.length} IOCs`);
      
    } catch (error) {
      logger.error('Cloud sync failed:', error);
      throw error;
    } finally {
      this.syncInProgress = false;
    }
  }

  async syncToCloud() {
    if (this.offlineMode || !this.syncEnabled) {
      logger.info('Offline mode - queuing changes for next sync');
      await this.queueLocalChanges();
      return;
    }
    
    logger.info('🔼 Starting local to cloud sync...');
    
    try {
      // Process queued changes
      const queuedChanges = await this.getQueuedChanges();
      
      for (const change of queuedChanges) {
        await this.processQueuedChange(change);
      }
      
      // Clear processed changes
      await this.clearProcessedChanges();
      
      logger.info(`✅ Local sync completed - ${queuedChanges.length} changes processed`);
      
    } catch (error) {
      logger.error('Local sync failed:', error);
      throw error;
    }
  }

  // =====================================================
  // LOCAL CACHE MANAGEMENT
  // =====================================================

  async cacheData(dataType, data) {
    const cachePath = `${this.cacheDir}/${dataType}.json`;
    const timestamp = new Date().toISOString();
    
    const cacheEntry = {
      dataType: dataType,
      timestamp: timestamp,
      machineId: this.machineId,
      count: data.length,
      data: data
    };
    
    await fs.writeJson(cachePath, cacheEntry);
    logger.info(`Cached ${data.length} ${dataType} entries`);
  }

  async getCachedData(dataType) {
    const cachePath = `${this.cacheDir}/${dataType}.json`;
    
    if (await fs.pathExists(cachePath)) {
      const cacheEntry = await fs.readJson(cachePath);
      return cacheEntry.data;
    }
    
    return [];
  }

  async getCacheStatus() {
    const cacheFiles = ['threat-actors', 'victims', 'iocs', 'vulnerabilities'];
    const status = {
      lastSync: this.lastSync,
      offlineMode: this.offlineMode,
      caches: {}
    };
    
    for (const file of cacheFiles) {
      const cachePath = `${this.cacheDir}/${file}.json`;
      
      if (await fs.pathExists(cachePath)) {
        const stats = await fs.stat(cachePath);
        const cache = await fs.readJson(cachePath);
        
        status.caches[file] = {
          count: cache.count || 0,
          lastUpdated: cache.timestamp,
          size: stats.size,
          age: Math.round((Date.now() - stats.mtime.getTime()) / (1000 * 60 * 60)) // hours
        };
      } else {
        status.caches[file] = {
          count: 0,
          lastUpdated: null,
          size: 0,
          age: null
        };
      }
    }
    
    return status;
  }

  // =====================================================
  // OFFLINE ANALYSIS
  // =====================================================

  async analyzeOffline(query, context = {}) {
    logger.info(`Performing offline analysis: ${query}`);
    
    try {
      // Get relevant cached data
      const relevantData = await this.getRelevantCachedData(query, context);
      
      // Use local LLM for analysis
      const analysis = await this.ollama.analyzeThreat(context, relevantData);
      
      // Cache the analysis result
      await this.cacheAnalysisResult(query, analysis, context);
      
      return analysis;
      
    } catch (error) {
      logger.error('Offline analysis failed:', error);
      throw error;
    }
  }

  async getRelevantCachedData(query, context) {
    const data = {
      threatActors: [],
      victims: [],
      iocs: [],
      vulnerabilities: []
    };
    
    // Load all cached data
    data.threatActors = await this.getCachedData('threat-actors');
    data.victims = await this.getCachedData('victims');
    data.iocs = await this.getCachedData('iocs');
    data.vulnerabilities = await this.getCachedData('vulnerabilities');
    
    // Filter based on query and context
    if (context.industry) {
      data.victims = data.victims.filter(v => 
        v.industry && v.industry.toLowerCase().includes(context.industry.toLowerCase())
      );
    }
    
    if (context.country) {
      data.victims = data.victims.filter(v => 
        v.country && v.country.toLowerCase().includes(context.country.toLowerCase())
      );
    }
    
    if (context.threatGroup) {
      data.victims = data.victims.filter(v => 
        v.threat_actors && v.threat_actors.group_name.toLowerCase().includes(context.threatGroup.toLowerCase())
      );
    }
    
    return data;
  }

  async cacheAnalysisResult(query, analysis, context) {
    const resultPath = `${this.offlineDir}/analysis-results.jsonl`;
    
    const result = {
      timestamp: new Date().toISOString(),
      machineId: this.machineId,
      query: query,
      context: context,
      analysis: analysis,
      cached: true
    };
    
    await fs.ensureFile(resultPath);
    await fs.appendFile(resultPath, JSON.stringify(result) + '\n');
  }

  // =====================================================
  // CHANGE QUEUE MANAGEMENT
  // =====================================================

  async queueLocalChanges() {
    // Queue any local changes for next sync
    const queuePath = `${this.offlineDir}/change-queue.json`;
    
    let queue = [];
    if (await fs.pathExists(queuePath)) {
      queue = await fs.readJson(queuePath);
    }
    
    // Add any new local changes
    const newChanges = await this.detectLocalChanges();
    queue.push(...newChanges);
    
    await fs.writeJson(queuePath, queue);
    logger.info(`Queued ${newChanges.length} changes for sync`);
  }

  async getQueuedChanges() {
    const queuePath = `${this.offlineDir}/change-queue.json`;
    
    if (await fs.pathExists(queuePath)) {
      return await fs.readJson(queuePath);
    }
    
    return [];
  }

  async processQueuedChange(change) {
    try {
      switch (change.type) {
        case 'victim':
          await this.supabase.insertVictim(change.data);
          break;
        case 'ioc':
          await this.supabase.insertIOC(change.data);
          break;
        case 'threatActor':
          await this.supabase.insertThreatActor(change.data);
          break;
        case 'vulnerability':
          await this.supabase.insertVulnerability(change.data);
          break;
        default:
          logger.warn(`Unknown change type: ${change.type}`);
      }
      
      logger.info(`Processed queued change: ${change.type}`);
    } catch (error) {
      logger.error(`Failed to process change: ${change.type}`, error);
      throw error;
    }
  }

  async clearProcessedChanges() {
    const queuePath = `${this.offlineDir}/change-queue.json`;
    await fs.writeJson(queuePath, []);
  }

  async detectLocalChanges() {
    // Detect changes made while offline
    // This would compare current local data with last synced state
    // For now, return empty array
    return [];
  }

  // =====================================================
  // LOCAL LLM KNOWLEDGE UPDATE
  // =====================================================

  async updateLocalKnowledge(data) {
    try {
      // Extract knowledge patterns from synced data
      const knowledge = this.extractKnowledgePatterns(data);
      
      // Update local LLM knowledge base
      await this.ollama.updateKnowledgeBase(knowledge);
      
      logger.info('Local LLM knowledge updated');
    } catch (error) {
      logger.error('Failed to update local LLM knowledge:', error);
    }
  }

  extractKnowledgePatterns(data) {
    const knowledge = {};
    
    // Extract threat actor patterns
    if (data.threatActors) {
      knowledge.activeGroups = data.threatActors
        .filter(actor => actor.last_activity && new Date(actor.last_activity) > new Date(Date.now() - 30 * 24 * 60 * 60 * 1000))
        .map(actor => ({
          name: actor.group_name,
          industries: actor.target_industries,
          countries: actor.target_countries
        }));
    }
    
    // Extract industry targeting patterns
    if (data.victims) {
      const industryTargeting = {};
      data.victims.forEach(victim => {
        if (victim.industry) {
          if (!industryTargeting[victim.industry]) {
            industryTargeting[victim.industry] = {
              count: 0,
              threatGroups: new Set()
            };
          }
          industryTargeting[victim.industry].count++;
          if (victim.threat_actors?.group_name) {
            industryTargeting[victim.industry].threatGroups.add(victim.threat_actors.group_name);
          }
        }
      });
      
      knowledge.industryTargeting = Object.entries(industryTargeting).map(([industry, data]) => ({
        industry,
        victimCount: data.count,
        threatGroups: Array.from(data.threatGroups)
      }));
    }
    
    return knowledge;
  }

  // =====================================================
  // SCHEDULED SYNC
  // =====================================================

  startScheduledSync(intervalMinutes = 15) {
    if (!this.syncEnabled) {
      logger.info('Scheduled sync disabled');
      return;
    }
    
    const cronPattern = `*/${intervalMinutes} * * * *`;
    
    cron.schedule(cronPattern, async () => {
      logger.info('⏰ Scheduled sync triggered');
      
      try {
        if (!this.offlineMode) {
          await this.syncFromCloud();
        }
        await this.syncToCloud();
      } catch (error) {
        logger.error('Scheduled sync failed:', error);
      }
    });
    
    logger.info(`Scheduled sync started - every ${intervalMinutes} minutes`);
  }

  // =====================================================
  // OFFLINE MODE OPERATIONS
  // =====================================================

  async enableOfflineMode() {
    logger.info('Enabling offline mode...');
    
    // Download full dataset if online
    if (!this.offlineMode) {
      await this.syncFromCloud();
    }
    
    // Ensure local LLM is ready
    await this.ollama.initialize();
    
    this.offlineMode = true;
    logger.info('✅ Offline mode enabled - full capabilities available');
  }

  async disableOfflineMode() {
    if (!this.syncEnabled) {
      logger.warn('Cannot disable offline mode - sync not enabled');
      return;
    }
    
    logger.info('Disabling offline mode...');
    
    // Sync any queued changes
    await this.syncToCloud();
    
    this.offlineMode = false;
    logger.info('✅ Online mode enabled - cloud sync active');
  }

  async getOfflineStatus() {
    const cacheStatus = await this.getCacheStatus();
    const llamaStatus = await this.ollama.getModelStatus();
    
    return {
      offlineMode: this.offlineMode,
      machineId: this.machineId,
      lastSync: this.lastSync,
      syncCount: await this.getSyncCount(),
      cache: cacheStatus,
      llm: llamaStatus,
      capabilities: {
        threatAnalysis: llamaStatus.available,
        cachedData: Object.keys(cacheStatus.caches).length > 0,
        fullOffline: this.offlineMode && llamaStatus.available
      }
    };
  }

  // =====================================================
  // HYBRID SEARCH
  // =====================================================

  async hybridSearch(query, options = {}) {
    const results = {
      source: this.offlineMode ? 'cache' : 'hybrid',
      query: query,
      results: {}
    };
    
    try {
      if (this.offlineMode) {
        // Search local cache
        results.results.victims = await this.searchCachedVictims(query);
        results.results.iocs = await this.searchCachedIOCs(query);
        results.results.threatActors = await this.searchCachedThreatActors(query);
      } else {
        // Search cloud database with local fallback
        try {
          results.results.victims = await this.supabase.getVictims(options);
          results.results.iocs = await this.supabase.getIOCs(options);
          results.results.threatActors = await this.supabase.getThreatActors(options);
          results.source = 'cloud';
        } catch (error) {
          logger.warn('Cloud search failed, falling back to cache');
          results.results.victims = await this.searchCachedVictims(query);
          results.results.iocs = await this.searchCachedIOCs(query);
          results.results.threatActors = await this.searchCachedThreatActors(query);
          results.source = 'cache_fallback';
        }
      }
      
      return results;
    } catch (error) {
      logger.error('Hybrid search failed:', error);
      throw error;
    }
  }

  async searchCachedVictims(query) {
    const victims = await this.getCachedData('victims');
    const lowerQuery = query.toLowerCase();
    
    return victims.filter(victim => 
      victim.company_name.toLowerCase().includes(lowerQuery) ||
      (victim.industry && victim.industry.toLowerCase().includes(lowerQuery)) ||
      (victim.threat_actors && victim.threat_actors.group_name.toLowerCase().includes(lowerQuery))
    );
  }

  async searchCachedIOCs(query) {
    const iocs = await this.getCachedData('iocs');
    const lowerQuery = query.toLowerCase();
    
    return iocs.filter(ioc => 
      ioc.value.toLowerCase().includes(lowerQuery) ||
      ioc.type.toLowerCase().includes(lowerQuery) ||
      ioc.source.toLowerCase().includes(lowerQuery)
    );
  }

  async searchCachedThreatActors(query) {
    const actors = await this.getCachedData('threat-actors');
    const lowerQuery = query.toLowerCase();
    
    return actors.filter(actor => 
      actor.group_name.toLowerCase().includes(lowerQuery) ||
      (actor.aliases && actor.aliases.some(alias => alias.toLowerCase().includes(lowerQuery))) ||
      (actor.target_industries && actor.target_industries.some(industry => industry.toLowerCase().includes(lowerQuery)))
    );
  }
}