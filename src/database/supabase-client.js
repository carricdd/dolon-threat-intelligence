import { createClient } from '@supabase/supabase-js';
import { config } from 'dotenv';
import { logger } from '../utils/logger.js';

// Load environment variables
config({ path: '.env.local' });

export class SupabaseClient {
  constructor() {
    this.supabaseUrl = process.env.DOLON_SUPABASE_URL || process.env.SUPABASE_URL;
    this.supabaseKey = process.env.DOLON_SUPABASE_ANON_KEY || process.env.SUPABASE_ANON_KEY;
    this.supabaseServiceKey = process.env.DOLON_SUPABASE_SERVICE_KEY || process.env.SUPABASE_SERVICE_KEY;
    
    if (!this.supabaseUrl || !this.supabaseKey) {
      throw new Error('Supabase credentials not found in environment');
    }
    
    this.client = createClient(this.supabaseUrl, this.supabaseKey);
    this.serviceClient = this.supabaseServiceKey ? 
      createClient(this.supabaseUrl, this.supabaseServiceKey) : null;
  }

  async initialize() {
    try {
      // Test connection
      const { data, error } = await this.client.from('threat_actors').select('count').limit(1);
      
      if (error && error.code === 'PGRST116') {
        // Table doesn't exist, need to run migrations
        logger.warn('Database tables not found - run migrations first');
        return false;
      } else if (error) {
        throw error;
      }
      
      logger.info('Supabase client initialized successfully');
      return true;
    } catch (error) {
      logger.error('Failed to initialize Supabase client:', error);
      throw error;
    }
  }

  // =====================================================
  // THREAT ACTORS
  // =====================================================

  async insertThreatActor(actor) {
    const { data, error } = await this.client
      .from('threat_actors')
      .insert({
        group_name: actor.groupName || actor.group_name,
        aliases: actor.aliases || [],
        status: actor.status || 'unknown',
        first_observed: actor.first_observed || actor.firstObserved,
        last_activity: actor.lastActivity || actor.last_activity,
        confidence_score: actor.confidenceScore || actor.confidence_score || 50,
        sophistication_level: actor.sophistication_level || actor.sophisticationLevel || 'unknown',
        primary_motivation: actor.primary_motivation || actor.primaryMotivation || 'unknown',
        target_industries: actor.targetIndustries || actor.target_industries || [],
        target_countries: actor.targetCountries || actor.target_countries || [],
        target_company_sizes: actor.targetCompanySizes || actor.target_company_sizes || [],
        preferred_attack_vectors: actor.preferredAttackVectors || actor.preferred_attack_vectors || [],
        signature_ttps: actor.signature_ttps || actor.ttps || {},
        infrastructure_patterns: actor.infrastructure_patterns || {},
        parent_group_id: actor.parent_group_id,
        successor_group_ids: actor.successor_group_ids || [],
        evolution_type: actor.evolution_type,
        evolution_date: actor.evolution_date,
        evolution_reason: actor.evolution_reason,
        metadata: actor.metadata || actor
      })
      .select()
      .single();

    if (error) {
      if (error.code === '23505') { // Unique violation
        return await this.updateThreatActor(actor.groupName || actor.group_name, actor);
      }
      throw error;
    }

    return data;
  }

  async updateThreatActor(groupName, updates) {
    const { data, error } = await this.client
      .from('threat_actors')
      .update({
        aliases: updates.aliases,
        status: updates.status,
        first_observed: updates.first_observed,
        last_activity: updates.lastActivity || updates.last_activity || new Date().toISOString(),
        target_industries: updates.targetIndustries || updates.target_industries || updates.primary_industries,
        target_countries: updates.targetCountries || updates.target_countries || updates.primary_countries,
        confidence_score: updates.confidenceScore || updates.confidence_score,
        sophistication_level: updates.sophistication_level,
        primary_motivation: updates.primary_motivation,
        signature_ttps: updates.signature_ttps || updates.ttps || {},
        infrastructure_patterns: updates.infrastructure_patterns || {},
        metadata: {
          ...updates.metadata,
          victim_count: updates.victim_count,
          active_sites: updates.active_sites,
          leak_sites: updates.leak_sites,
          extensions: updates.extensions,
          btc_addresses: updates.btc_addresses,
          tools_used: updates.tools_used,
          updated_at: new Date().toISOString()
        }
      })
      .eq('group_name', groupName)
      .select()
      .single();

    if (error) throw error;
    return data;
  }

  async getThreatActors(filters = {}) {
    let query = this.client.from('threat_actors').select('*');
    
    if (filters.active) {
      const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
      query = query.gte('last_activity', thirtyDaysAgo.toISOString());
    }
    
    if (filters.industry) {
      query = query.contains('target_industries', [filters.industry]);
    }
    
    if (filters.country) {
      query = query.contains('target_countries', [filters.country]);
    }
    
    const { data, error } = await query.order('last_activity', { ascending: false });
    
    if (error) throw error;
    return data;
  }

  // =====================================================
  // VICTIMS
  // =====================================================

  async insertVictim(victim) {
    // Get threat actor ID if we have the group name
    let threatActorId = null;
    if (victim.threatGroup || victim.threat_group) {
      const { data: actor } = await this.client
        .from('threat_actors')
        .select('id')
        .eq('group_name', victim.threatGroup || victim.threat_group)
        .single();
      
      threatActorId = actor?.id;
    }

    const { data, error } = await this.client
      .from('victims')
      .insert({
        company_name: victim.companyName || victim.company_name,
        threat_actor_id: threatActorId,
        industry: victim.industry,
        country: victim.country,
        discovered_date: victim.discoveredDate || victim.discovered_date,
        data_stolen: victim.dataStolen || victim.data_stolen || false,
        ransom_paid: victim.ransomPaid || victim.ransom_paid,
        impact_score: victim.impactScore || victim.impact_score,
        victim_url: victim.victimUrl || victim.victim_url,
        coordinates: victim.coordinates ? `POINT(${victim.coordinates.lng} ${victim.coordinates.lat})` : null,
        metadata: victim.metadata || victim
      })
      .select()
      .single();

    if (error) {
      if (error.code === '23505') { // Unique violation based on composite key
        logger.warn(`Duplicate victim: ${victim.companyName || victim.company_name}`);
        return null;
      }
      throw error;
    }

    return data;
  }

  async getVictims(filters = {}) {
    let query = this.client
      .from('victims')
      .select(`
        *,
        threat_actors!inner (
          group_name,
          aliases,
          ttps
        )
      `);
    
    if (filters.industry) {
      query = query.eq('industry', filters.industry);
    }
    
    if (filters.country) {
      query = query.eq('country', filters.country);
    }
    
    if (filters.threatGroup) {
      query = query.eq('threat_actors.group_name', filters.threatGroup);
    }
    
    if (filters.dateRange) {
      query = query.gte('discovered_date', filters.dateRange.start)
                   .lte('discovered_date', filters.dateRange.end);
    }
    
    const { data, error } = await query.order('discovered_date', { ascending: false });
    
    if (error) throw error;
    return data;
  }

  async getVictimsByLocation() {
    const { data, error } = await this.client
      .from('victims')
      .select(`
        id,
        company_name,
        industry,
        country,
        coordinates,
        discovered_date,
        threat_actors!inner (group_name)
      `)
      .not('coordinates', 'is', null);
    
    if (error) throw error;
    return data;
  }

  // =====================================================
  // IOCs
  // =====================================================

  async insertIOC(ioc) {
    // Get threat actor ID if available
    let threatActorId = null;
    if (ioc.threatGroup || ioc.threat_group) {
      const { data: actor } = await this.client
        .from('threat_actors')
        .select('id')
        .eq('group_name', ioc.threatGroup || ioc.threat_group)
        .single();
      
      threatActorId = actor?.id;
    }

    const { data, error } = await this.client
      .from('iocs')
      .insert({
        value: ioc.value,
        type: ioc.type,
        source: ioc.source,
        confidence: ioc.confidence || 50,
        threat_actor_id: threatActorId,
        campaigns: ioc.campaigns || [],
        first_seen: ioc.firstSeen || ioc.first_seen || new Date().toISOString(),
        last_seen: ioc.lastSeen || ioc.last_seen || new Date().toISOString(),
        metadata: ioc.metadata || ioc
      })
      .select()
      .single();

    if (error) {
      if (error.code === '23505') { // Unique violation
        return await this.updateIOC(ioc.value, ioc);
      }
      throw error;
    }

    return data;
  }

  async updateIOC(value, updates) {
    const { data, error } = await this.client
      .from('iocs')
      .update({
        confidence: updates.confidence,
        last_seen: updates.lastSeen || updates.last_seen || new Date().toISOString(),
        campaigns: updates.campaigns,
        metadata: updates.metadata || updates
      })
      .eq('value', value)
      .select()
      .single();

    if (error) throw error;
    return data;
  }

  async getIOCs(filters = {}) {
    let query = this.client
      .from('iocs')
      .select(`
        *,
        threat_actors (
          group_name,
          aliases
        )
      `);
    
    if (filters.type) {
      query = query.eq('type', filters.type);
    }
    
    if (filters.source) {
      query = query.eq('source', filters.source);
    }
    
    if (filters.threatGroup) {
      query = query.eq('threat_actors.group_name', filters.threatGroup);
    }
    
    if (filters.minConfidence) {
      query = query.gte('confidence', filters.minConfidence);
    }
    
    const { data, error } = await query.order('last_seen', { ascending: false });
    
    if (error) throw error;
    return data;
  }

  // =====================================================
  // VULNERABILITIES
  // =====================================================

  async insertVulnerability(vuln) {
    const { data, error } = await this.client
      .from('vulnerabilities')
      .insert({
        cve_id: vuln.cveId || vuln.cve_id,
        title: vuln.title,
        description: vuln.description,
        cvss_score: vuln.cvssScore || vuln.cvss_score,
        exploit_available: vuln.exploitAvailable || vuln.exploit_available || false,
        affected_products: vuln.affectedProducts || vuln.affected_products || [],
        published_date: vuln.publishedDate || vuln.published_date,
        metadata: vuln.metadata || vuln
      })
      .select()
      .single();

    if (error) {
      if (error.code === '23505') { // Unique violation
        logger.warn(`Duplicate vulnerability: ${vuln.cveId || vuln.cve_id}`);
        return null;
      }
      throw error;
    }

    return data;
  }

  async getVulnerabilities(filters = {}) {
    let query = this.client.from('vulnerabilities').select('*');
    
    if (filters.exploitAvailable) {
      query = query.eq('exploit_available', true);
    }
    
    if (filters.minCVSS) {
      query = query.gte('cvss_score', filters.minCVSS);
    }
    
    if (filters.product) {
      query = query.contains('affected_products', [filters.product]);
    }
    
    const { data, error } = await query.order('published_date', { ascending: false });
    
    if (error) throw error;
    return data;
  }

  // =====================================================
  // CUSTOMER ASSETS
  // =====================================================

  async insertCustomerAsset(asset) {
    const { data, error } = await this.client
      .from('customer_assets')
      .insert({
        customer_name: asset.customerName || asset.customer_name,
        asset_type: asset.assetType || asset.asset_type,
        asset_value: asset.assetValue || asset.asset_value,
        industry: asset.industry,
        risk_score: asset.riskScore || asset.risk_score || 0,
        threat_matches: asset.threatMatches || asset.threat_matches || 0,
        last_assessed: asset.lastAssessed || asset.last_assessed,
        metadata: asset.metadata || asset
      })
      .select()
      .single();

    if (error) throw error;
    return data;
  }

  async getCustomerAssets(customerName) {
    const { data, error } = await this.client
      .from('customer_assets')
      .select('*')
      .eq('customer_name', customerName)
      .order('risk_score', { ascending: false });
    
    if (error) throw error;
    return data;
  }

  // =====================================================
  // ANALYTICS
  // =====================================================

  async getDashboardSummary() {
    const [victims, iocs, actors, vulns] = await Promise.all([
      this.client.from('victims').select('id', { count: 'exact', head: true }),
      this.client.from('iocs').select('id', { count: 'exact', head: true }),
      this.client.from('threat_actors').select('id', { count: 'exact', head: true }),
      this.client.from('vulnerabilities').select('id', { count: 'exact', head: true })
    ]);

    return {
      totalVictims: victims.count || 0,
      totalIOCs: iocs.count || 0,
      totalThreatActors: actors.count || 0,
      totalVulnerabilities: vulns.count || 0,
      lastUpdated: new Date().toISOString()
    };
  }

  async getThreatTrends(days = 30) {
    const startDate = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
    
    const { data, error } = await this.client
      .from('victims')
      .select(`
        discovered_date,
        industry,
        country,
        threat_actors!inner (group_name)
      `)
      .gte('discovered_date', startDate.toISOString());
    
    if (error) throw error;
    
    // Process trends
    const trends = {
      byIndustry: {},
      byCountry: {},
      byThreatGroup: {},
      timeline: {}
    };
    
    data.forEach(victim => {
      const industry = victim.industry || 'unknown';
      const country = victim.country || 'unknown';
      const group = victim.threat_actors?.group_name || 'unknown';
      const date = victim.discovered_date?.slice(0, 10); // YYYY-MM-DD
      
      trends.byIndustry[industry] = (trends.byIndustry[industry] || 0) + 1;
      trends.byCountry[country] = (trends.byCountry[country] || 0) + 1;
      trends.byThreatGroup[group] = (trends.byThreatGroup[group] || 0) + 1;
      trends.timeline[date] = (trends.timeline[date] || 0) + 1;
    });
    
    return trends;
  }

  // =====================================================
  // BULK OPERATIONS
  // =====================================================

  async bulkInsertVictims(victims) {
    const batchSize = 100;
    const results = [];
    
    for (let i = 0; i < victims.length; i += batchSize) {
      const batch = victims.slice(i, i + batchSize);
      
      try {
        const { data, error } = await this.client
          .from('victims')
          .insert(batch)
          .select();
        
        if (error) {
          logger.error(`Bulk insert error for batch ${i/batchSize + 1}:`, error);
          continue;
        }
        
        results.push(...(data || []));
      } catch (error) {
        logger.error(`Bulk insert failed for batch ${i/batchSize + 1}:`, error);
      }
    }
    
    logger.info(`Bulk insert completed: ${results.length} victims inserted`);
    return results;
  }

  async bulkInsertIOCs(iocs) {
    const batchSize = 100;
    const results = [];
    
    for (let i = 0; i < iocs.length; i += batchSize) {
      const batch = iocs.slice(i, i + batchSize);
      
      try {
        const { data, error } = await this.client
          .from('iocs')
          .insert(batch)
          .select();
        
        if (error) {
          logger.error(`Bulk insert error for batch ${i/batchSize + 1}:`, error);
          continue;
        }
        
        results.push(...(data || []));
      } catch (error) {
        logger.error(`Bulk insert failed for batch ${i/batchSize + 1}:`, error);
      }
    }
    
    logger.info(`Bulk insert completed: ${results.length} IOCs inserted`);
    return results;
  }
}