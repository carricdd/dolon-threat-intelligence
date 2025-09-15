import { createClient } from '@supabase/supabase-js';
import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import crypto from 'crypto';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

export class BreachDeduplicationEngine {
  constructor() {
    this.supabase = null;
    this.initialized = false;
    this.similarityThresholds = {
      company_name: 0.90,
      domain_name: 0.95,
      incident_date: 7, // days
      description: 0.70,
      source_similarity: 0.80
    };
    
    this.deduplicationStrategies = new Map();
    this.registerDeduplicationStrategies();
  }

  async initialize() {
    try {
      const config = this.loadConfig();
      
      this.supabase = createClient(
        config.DOLON_SUPABASE_URL,
        config.DOLON_SUPABASE_SERVICE_KEY
      );

      this.initialized = true;
      console.log('✅ Breach Deduplication Engine initialized');
      return true;

    } catch (error) {
      console.error('❌ Failed to initialize Breach Deduplication Engine:', error.message);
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

  registerDeduplicationStrategies() {
    // Exact match strategy
    this.deduplicationStrategies.set('exact_match', {
      name: 'Exact Match',
      description: 'Identifies exact duplicates based on key fields',
      weight: 1.0,
      matcher: this.exactMatcher.bind(this)
    });

    // Fuzzy company name matching
    this.deduplicationStrategies.set('fuzzy_company', {
      name: 'Fuzzy Company Matching',
      description: 'Identifies similar company names with minor variations',
      weight: 0.85,
      matcher: this.fuzzyCompanyMatcher.bind(this)
    });

    // Domain-based matching
    this.deduplicationStrategies.set('domain_match', {
      name: 'Domain-based Matching',
      description: 'Matches breaches based on domain ownership',
      weight: 0.90,
      matcher: this.domainMatcher.bind(this)
    });

    // Temporal clustering
    this.deduplicationStrategies.set('temporal_cluster', {
      name: 'Temporal Clustering',
      description: 'Groups breaches that occurred within similar timeframes',
      weight: 0.70,
      matcher: this.temporalClusterMatcher.bind(this)
    });

    // Source cross-reference
    this.deduplicationStrategies.set('source_reference', {
      name: 'Source Cross-reference',
      description: 'Identifies the same incident reported by multiple sources',
      weight: 0.80,
      matcher: this.sourceReferenceMatcher.bind(this)
    });
  }

  async createUnifiedBreachDatabase() {
    if (!this.initialized) {
      throw new Error('Engine not initialized');
    }

    console.log('🔄 Creating unified breach database with deduplication...');
    
    const results = {
      totalRecords: 0,
      duplicatesFound: 0,
      clustersCreated: 0,
      mergedRecords: 0,
      unifiedRecords: 0,
      processing_time: 0
    };

    const startTime = Date.now();

    try {
      // Step 1: Load all breach records from various tables
      console.log('📊 Loading breach records from all sources...');
      const allRecords = await this.loadAllBreachRecords();
      results.totalRecords = allRecords.length;

      // Step 2: Apply deduplication strategies
      console.log('🔍 Analyzing for duplicates and similarities...');
      const duplicateClusters = await this.identifyDuplicateClusters(allRecords);
      results.duplicatesFound = duplicateClusters.reduce((sum, cluster) => sum + cluster.records.length, 0);
      results.clustersCreated = duplicateClusters.length;

      // Step 3: Merge duplicate records
      console.log('🔧 Merging duplicate records...');
      const unifiedRecords = await this.mergeDuplicateRecords(duplicateClusters, allRecords);
      results.mergedRecords = allRecords.length - unifiedRecords.length;
      results.unifiedRecords = unifiedRecords.length;

      // Step 4: Store unified records
      console.log('💾 Storing unified breach database...');
      await this.storeUnifiedRecords(unifiedRecords);

      // Step 5: Create deduplication report
      await this.createDeduplicationReport(results, duplicateClusters);

      results.processing_time = Date.now() - startTime;
      
      console.log('✅ Unified breach database created successfully');
      console.log(`📊 Summary: ${results.unifiedRecords} unified records from ${results.totalRecords} original records`);
      console.log(`🔄 Merged: ${results.mergedRecords} duplicates in ${results.clustersCreated} clusters`);

      return results;

    } catch (error) {
      console.error('❌ Failed to create unified breach database:', error.message);
      throw error;
    }
  }

  async loadAllBreachRecords() {
    const allRecords = [];
    
    // Load from victims table
    const { data: victims, error: victimsError } = await this.supabase
      .from('victims')
      .select('*');

    if (victimsError) {
      console.warn('⚠️ Could not load victims:', victimsError.message);
    } else {
      victims.forEach(victim => {
        allRecords.push({
          ...victim,
          record_type: 'victim',
          source_table: 'victims'
        });
      });
    }

    // Load from campaigns (breach-related)
    const { data: campaigns, error: campaignsError } = await this.supabase
      .from('campaigns')
      .select(`
        *,
        threat_actors(name, aliases),
        victims(company_name, industry, country)
      `)
      .not('victims', 'is', null);

    if (campaignsError) {
      console.warn('⚠️ Could not load campaigns:', campaignsError.message);
    } else {
      campaigns.forEach(campaign => {
        campaign.victims.forEach(victim => {
          allRecords.push({
            id: `campaign_${campaign.id}_victim_${victim.id}`,
            company_name: victim.company_name,
            industry: victim.industry,
            country: victim.country,
            date_discovered: campaign.start_date,
            threat_actor: campaign.threat_actors?.name,
            campaign_name: campaign.campaign_name,
            description: campaign.description,
            record_type: 'campaign_victim',
            source_table: 'campaigns',
            campaign_id: campaign.id
          });
        });
      });
    }

    // Load from any external sources stored in raw format
    try {
      const { data: rawData, error: rawError } = await this.supabase
        .from('raw_intelligence')
        .select('*')
        .ilike('type', '%breach%');

      if (!rawError && rawData) {
        rawData.forEach(raw => {
          if (raw.data && raw.data.company_name) {
            allRecords.push({
              ...raw.data,
              record_type: 'raw_intelligence',
              source_table: 'raw_intelligence',
              raw_id: raw.id
            });
          }
        });
      }
    } catch (error) {
      console.warn('⚠️ Raw intelligence table not available');
    }

    console.log(`📈 Loaded ${allRecords.length} breach records from all sources`);
    return allRecords;
  }

  async identifyDuplicateClusters(records) {
    const clusters = [];
    const processed = new Set();

    console.log('🔍 Running deduplication analysis...');

    for (let i = 0; i < records.length; i++) {
      if (processed.has(i)) continue;

      const primaryRecord = records[i];
      const cluster = {
        id: `cluster_${clusters.length + 1}`,
        primaryRecord: primaryRecord,
        records: [{ index: i, record: primaryRecord, similarity: 1.0 }],
        strategies: [],
        confidence: 1.0
      };

      // Find similar records using all strategies
      for (let j = i + 1; j < records.length; j++) {
        if (processed.has(j)) continue;

        const candidateRecord = records[j];
        const similarityResults = await this.calculateSimilarity(primaryRecord, candidateRecord);

        if (similarityResults.totalSimilarity >= 0.75) { // 75% similarity threshold
          cluster.records.push({
            index: j,
            record: candidateRecord,
            similarity: similarityResults.totalSimilarity,
            matchingStrategies: similarityResults.strategies
          });
          
          processed.add(j);
        }
      }

      // Only create clusters with multiple records
      if (cluster.records.length > 1) {
        cluster.confidence = this.calculateClusterConfidence(cluster);
        cluster.strategies = this.getClusterStrategies(cluster);
        clusters.push(cluster);
        processed.add(i);
      }
    }

    console.log(`🎯 Identified ${clusters.length} duplicate clusters`);
    return clusters;
  }

  async calculateSimilarity(record1, record2) {
    const strategyResults = [];
    let totalWeight = 0;
    let totalScore = 0;

    for (const [strategyId, strategy] of this.deduplicationStrategies) {
      try {
        const similarity = await strategy.matcher(record1, record2);
        
        if (similarity > 0) {
          strategyResults.push({
            strategy: strategyId,
            name: strategy.name,
            similarity: similarity,
            weight: strategy.weight
          });
          
          totalScore += similarity * strategy.weight;
          totalWeight += strategy.weight;
        }
      } catch (error) {
        console.warn(`⚠️ Strategy ${strategyId} failed:`, error.message);
      }
    }

    return {
      totalSimilarity: totalWeight > 0 ? totalScore / totalWeight : 0,
      strategies: strategyResults
    };
  }

  // Deduplication strategy implementations
  async exactMatcher(record1, record2) {
    const exactFields = ['company_name', 'date_discovered'];
    let matches = 0;

    for (const field of exactFields) {
      if (record1[field] && record2[field] && 
          this.normalizeString(record1[field]) === this.normalizeString(record2[field])) {
        matches++;
      }
    }

    return matches / exactFields.length;
  }

  async fuzzyCompanyMatcher(record1, record2) {
    if (!record1.company_name || !record2.company_name) return 0;

    const name1 = this.normalizeCompanyName(record1.company_name);
    const name2 = this.normalizeCompanyName(record2.company_name);

    return this.calculateStringSimilarity(name1, name2);
  }

  async domainMatcher(record1, record2) {
    const domain1 = this.extractDomain(record1);
    const domain2 = this.extractDomain(record2);

    if (!domain1 || !domain2) return 0;

    return domain1 === domain2 ? 1.0 : 0;
  }

  async temporalClusterMatcher(record1, record2) {
    if (!record1.date_discovered || !record2.date_discovered) return 0;

    const date1 = new Date(record1.date_discovered);
    const date2 = new Date(record2.date_discovered);
    
    const daysDiff = Math.abs((date1 - date2) / (1000 * 60 * 60 * 24));

    if (daysDiff <= this.similarityThresholds.incident_date) {
      return Math.max(0, 1 - (daysDiff / this.similarityThresholds.incident_date));
    }

    return 0;
  }

  async sourceReferenceMatcher(record1, record2) {
    // Check if different sources are reporting the same incident
    if (record1.source_table === record2.source_table) return 0;

    // Look for cross-references in descriptions or URLs
    const desc1 = (record1.description || '').toLowerCase();
    const desc2 = (record2.description || '').toLowerCase();
    
    const url1 = record1.source_url || '';
    const url2 = record2.source_url || '';

    // Check for shared unique identifiers
    const sharedIdentifiers = this.findSharedIdentifiers(desc1 + url1, desc2 + url2);
    
    return sharedIdentifiers.length > 0 ? 0.8 : 0;
  }

  async mergeDuplicateRecords(clusters, allRecords) {
    const unifiedRecords = [];
    const processedIndices = new Set();

    // Process clusters
    for (const cluster of clusters) {
      const mergedRecord = await this.mergeClusterRecords(cluster);
      unifiedRecords.push(mergedRecord);

      // Mark all records in cluster as processed
      cluster.records.forEach(recordRef => {
        processedIndices.add(recordRef.index);
      });
    }

    // Add non-clustered records
    allRecords.forEach((record, index) => {
      if (!processedIndices.has(index)) {
        unifiedRecords.push({
          ...record,
          unified_id: this.generateUnifiedId(record),
          confidence_score: 1.0,
          merge_strategy: 'no_merge_needed',
          source_count: 1
        });
      }
    });

    return unifiedRecords;
  }

  async mergeClusterRecords(cluster) {
    const records = cluster.records.map(ref => ref.record);
    const primaryRecord = cluster.primaryRecord;

    // Start with the primary record as base
    const mergedRecord = { ...primaryRecord };
    
    // Merge strategy: most complete and recent data wins
    mergedRecord.unified_id = this.generateUnifiedId(primaryRecord);
    mergedRecord.confidence_score = cluster.confidence;
    mergedRecord.merge_strategy = 'cluster_merge';
    mergedRecord.source_count = records.length;
    mergedRecord.source_records = records.map(r => ({
      source_table: r.source_table,
      source_id: r.id,
      record_type: r.record_type
    }));

    // Merge fields using priority rules
    records.forEach(record => {
      // Prefer more complete data
      Object.keys(record).forEach(key => {
        if (record[key] && !mergedRecord[key]) {
          mergedRecord[key] = record[key];
        }
        
        // Special handling for arrays (aliases, data types, etc.)
        if (Array.isArray(record[key]) && Array.isArray(mergedRecord[key])) {
          mergedRecord[key] = [...new Set([...mergedRecord[key], ...record[key]])];
        }
        
        // Prefer more recent dates
        if (key.includes('date') && record[key] && mergedRecord[key]) {
          if (new Date(record[key]) > new Date(mergedRecord[key])) {
            mergedRecord[key] = record[key];
          }
        }
      });
    });

    // Generate merged metadata
    mergedRecord.merged_at = new Date().toISOString();
    mergedRecord.original_records_count = records.length;
    mergedRecord.dedup_strategies = cluster.strategies;

    return mergedRecord;
  }

  async storeUnifiedRecords(unifiedRecords) {
    // Create or clear unified breach table
    await this.createUnifiedBreachTable();

    console.log('💾 Inserting unified records...');
    
    const batchSize = 100;
    let inserted = 0;

    for (let i = 0; i < unifiedRecords.length; i += batchSize) {
      const batch = unifiedRecords.slice(i, i + batchSize);
      
      try {
        const { error } = await this.supabase
          .from('unified_breaches')
          .insert(batch);

        if (error) {
          console.warn(`⚠️ Failed to insert batch ${i}-${i + batch.length}:`, error.message);
        } else {
          inserted += batch.length;
        }
      } catch (error) {
        console.warn(`⚠️ Batch insert error:`, error.message);
      }
    }

    console.log(`✅ Inserted ${inserted}/${unifiedRecords.length} unified records`);
  }

  async createUnifiedBreachTable() {
    const createTableSQL = `
      CREATE TABLE IF NOT EXISTS unified_breaches (
        id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
        unified_id TEXT UNIQUE NOT NULL,
        company_name TEXT NOT NULL,
        industry TEXT,
        country TEXT,
        date_discovered DATE,
        description TEXT,
        threat_actor TEXT,
        campaign_name TEXT,
        ransom_amount TEXT,
        data_types_affected TEXT[],
        accounts_affected BIGINT,
        impact_severity TEXT,
        source_url TEXT,
        confidence_score DECIMAL(3,2),
        merge_strategy TEXT,
        source_count INTEGER,
        source_records JSONB,
        dedup_strategies TEXT[],
        merged_at TIMESTAMPTZ DEFAULT NOW(),
        created_at TIMESTAMPTZ DEFAULT NOW(),
        updated_at TIMESTAMPTZ DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_unified_breaches_company ON unified_breaches(company_name);
      CREATE INDEX IF NOT EXISTS idx_unified_breaches_industry ON unified_breaches(industry);
      CREATE INDEX IF NOT EXISTS idx_unified_breaches_date ON unified_breaches(date_discovered);
      CREATE INDEX IF NOT EXISTS idx_unified_breaches_threat_actor ON unified_breaches(threat_actor);
      CREATE INDEX IF NOT EXISTS idx_unified_breaches_unified_id ON unified_breaches(unified_id);
    `;

    const { error } = await this.supabase.rpc('execute_sql', {
      query: createTableSQL
    });

    if (error) {
      console.warn('⚠️ Could not create unified_breaches table:', error.message);
      // Try alternative approach
      await this.createTableViaInsert();
    }
  }

  async createTableViaInsert() {
    // Create table by inserting a sample record then deleting it
    const sampleRecord = {
      unified_id: 'sample_record_delete_me',
      company_name: 'Sample Company',
      confidence_score: 1.0,
      merge_strategy: 'sample',
      source_count: 1
    };

    const { error: insertError } = await this.supabase
      .from('unified_breaches')
      .insert([sampleRecord]);

    if (!insertError) {
      await this.supabase
        .from('unified_breaches')
        .delete()
        .eq('unified_id', 'sample_record_delete_me');
    }
  }

  async createDeduplicationReport(results, clusters) {
    const report = {
      timestamp: new Date().toISOString(),
      summary: results,
      clusters: clusters.map(cluster => ({
        id: cluster.id,
        recordCount: cluster.records.length,
        confidence: cluster.confidence,
        primaryRecord: {
          company: cluster.primaryRecord.company_name,
          source: cluster.primaryRecord.source_table,
          date: cluster.primaryRecord.date_discovered
        },
        strategies: cluster.strategies
      })),
      statistics: {
        deduplicationRate: (results.mergedRecords / results.totalRecords) * 100,
        averageClusterSize: clusters.length > 0 ? 
          clusters.reduce((sum, c) => sum + c.records.length, 0) / clusters.length : 0,
        highConfidenceClusters: clusters.filter(c => c.confidence >= 0.9).length
      },
      recommendations: this.generateDeduplicationRecommendations(results, clusters)
    };

    const reportPath = join(__dirname, '../../reports/deduplication-report.json');
    
    try {
      const fs = await import('fs');
      fs.writeFileSync(reportPath, JSON.stringify(report, null, 2));
      console.log(`📄 Deduplication report saved: ${reportPath}`);
    } catch (error) {
      console.warn('⚠️ Could not save deduplication report');
    }

    return report;
  }

  generateDeduplicationRecommendations(results, clusters) {
    const recommendations = [];

    if (results.mergedRecords / results.totalRecords > 0.3) {
      recommendations.push({
        type: 'high_duplication',
        priority: 'high',
        message: `High duplication rate (${Math.round((results.mergedRecords / results.totalRecords) * 100)}%). Consider improving source filtering.`
      });
    }

    const lowConfidenceClusters = clusters.filter(c => c.confidence < 0.7);
    if (lowConfidenceClusters.length > 0) {
      recommendations.push({
        type: 'low_confidence',
        priority: 'medium',
        message: `${lowConfidenceClusters.length} clusters have low confidence. Manual review recommended.`,
        clusters: lowConfidenceClusters.map(c => c.id)
      });
    }

    return recommendations;
  }

  // Utility methods
  calculateClusterConfidence(cluster) {
    const avgSimilarity = cluster.records.reduce((sum, r) => sum + r.similarity, 0) / cluster.records.length;
    const strategyCount = new Set(cluster.records.flatMap(r => r.matchingStrategies?.map(s => s.strategy) || [])).size;
    
    return Math.min(1.0, avgSimilarity * 0.8 + (strategyCount / this.deduplicationStrategies.size) * 0.2);
  }

  getClusterStrategies(cluster) {
    const strategies = new Set();
    cluster.records.forEach(record => {
      if (record.matchingStrategies) {
        record.matchingStrategies.forEach(strategy => {
          strategies.add(strategy.strategy);
        });
      }
    });
    return Array.from(strategies);
  }

  normalizeString(str) {
    if (!str) return '';
    return str.toLowerCase().trim().replace(/\s+/g, ' ');
  }

  normalizeCompanyName(name) {
    if (!name) return '';
    
    return name
      .toLowerCase()
      .trim()
      .replace(/\b(inc|llc|ltd|corp|corporation|company|co)\b\.?/gi, '')
      .replace(/[^a-z0-9\s]/g, '')
      .replace(/\s+/g, ' ')
      .trim();
  }

  extractDomain(record) {
    // Try to extract domain from various fields
    const sources = [
      record.source_url,
      record.company_website,
      record.domain,
      record.description
    ].filter(Boolean);

    for (const source of sources) {
      const domainMatch = source.match(/(?:https?:\/\/)?(?:www\.)?([a-z0-9.-]+\.[a-z]{2,})/i);
      if (domainMatch) {
        return domainMatch[1].toLowerCase();
      }
    }

    return null;
  }

  calculateStringSimilarity(str1, str2) {
    if (!str1 || !str2) return 0;
    
    // Simplified Levenshtein distance-based similarity
    const maxLength = Math.max(str1.length, str2.length);
    const distance = this.levenshteinDistance(str1, str2);
    
    return Math.max(0, 1 - (distance / maxLength));
  }

  levenshteinDistance(str1, str2) {
    const matrix = Array(str2.length + 1).fill(null).map(() => Array(str1.length + 1).fill(null));

    for (let i = 0; i <= str1.length; i++) matrix[0][i] = i;
    for (let j = 0; j <= str2.length; j++) matrix[j][0] = j;

    for (let j = 1; j <= str2.length; j++) {
      for (let i = 1; i <= str1.length; i++) {
        const cost = str1[i - 1] === str2[j - 1] ? 0 : 1;
        matrix[j][i] = Math.min(
          matrix[j][i - 1] + 1,     // deletion
          matrix[j - 1][i] + 1,     // insertion
          matrix[j - 1][i - 1] + cost // substitution
        );
      }
    }

    return matrix[str2.length][str1.length];
  }

  findSharedIdentifiers(text1, text2) {
    const identifiers = [];
    
    // Look for shared file hashes
    const hashRegex = /\b[a-f0-9]{32,64}\b/gi;
    const hashes1 = text1.match(hashRegex) || [];
    const hashes2 = text2.match(hashRegex) || [];
    
    hashes1.forEach(hash => {
      if (hashes2.includes(hash)) {
        identifiers.push({ type: 'hash', value: hash });
      }
    });

    // Look for shared URLs or domains
    const urlRegex = /https?:\/\/[^\s]+/gi;
    const urls1 = text1.match(urlRegex) || [];
    const urls2 = text2.match(urlRegex) || [];
    
    urls1.forEach(url => {
      if (urls2.some(u => u.includes(url.split('/')[2]))) {
        identifiers.push({ type: 'url', value: url });
      }
    });

    return identifiers;
  }

  generateUnifiedId(record) {
    const key = [
      this.normalizeCompanyName(record.company_name || ''),
      record.date_discovered || '',
      record.industry || ''
    ].join('|');

    return crypto.createHash('sha256').update(key).digest('hex').substring(0, 16);
  }

  async getUnifiedBreachStats() {
    if (!this.initialized) {
      await this.initialize();
    }

    try {
      const { count, error } = await this.supabase
        .from('unified_breaches')
        .select('*', { count: 'exact', head: true });

      if (error) {
        return { total: 0, error: error.message };
      }

      return { total: count };
    } catch (error) {
      return { total: 0, error: error.message };
    }
  }
}