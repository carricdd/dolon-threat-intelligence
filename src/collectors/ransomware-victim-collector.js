/**
 * Ransomware Victim Collector - ACTUALLY GETS THE DATA YOU ASKED FOR
 * Collects from ALL the sources in darknet-resources.md that track victims
 */

import axios from 'axios';
import { logger } from '../utils/logger.js';
import { ConfidenceScorer } from '../utils/confidence-scoring.js';

export class RansomwareVictimCollector {
  constructor() {
    this.confidenceScorer = new ConfidenceScorer();
    this.sources = [
      {
        name: 'Ransomware.live API',
        url: 'https://api.ransomware.live/v1/posts',
        type: 'json',
        active: true,
        parser: 'parseRansomwareLive'
      },
      {
        name: 'Ransomware.live Groups',
        url: 'https://api.ransomware.live/v1/groups',
        type: 'json', 
        active: true,
        parser: 'parseRansomwareLiveGroups'
      },
      {
        name: 'RansomWatch GitHub',
        url: 'https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json',
        type: 'json',
        active: true,
        parser: 'parseRansomWatch'
      },
      {
        name: 'Comprehensive Ransomware Tracking Sheet',
        url: 'https://docs.google.com/spreadsheets/d/1TWS238xacAto-fLKh1n5uTsdijWdCEsGIM0Y0Hvmc5g/export?format=csv',
        type: 'csv',
        active: true,
        parser: 'parseComprehensiveSheet'
      }
    ];
    
    this.victims = [];
    this.threatActors = [];
    this.statistics = {
      totalVictims: 0,
      totalThreatActors: 0,
      sourceBreakdown: {},
      industryBreakdown: {},
      countryBreakdown: {}
    };
  }

  /**
   * Main collection method - gets ALL victim data
   */
  async collectAllVictimData() {
    logger.info('🎯 Starting COMPREHENSIVE victim data collection...');
    
    for (const source of this.sources) {
      if (!source.active) continue;
      
      try {
        logger.info(`📡 Collecting from ${source.name}...`);
        
        const response = await axios.get(source.url, {
          timeout: 30000,
          headers: {
            'User-Agent': 'Dolon-Threat-Intelligence/1.0'
          }
        });
        
        // Parse based on source type
        const parseMethod = this[source.parser];
        if (parseMethod) {
          const results = await parseMethod.call(this, response.data, source);
          
          this.statistics.sourceBreakdown[source.name] = {
            victims: results.victims?.length || 0,
            threatActors: results.threatActors?.length || 0
          };
          
          logger.info(`✅ ${source.name}: ${results.victims?.length || 0} victims, ${results.threatActors?.length || 0} groups`);
        }
        
        // Rate limiting
        await new Promise(resolve => setTimeout(resolve, 2000));
        
      } catch (error) {
        logger.warn(`⚠️ Failed to collect from ${source.name}:`, error.message);
        this.statistics.sourceBreakdown[source.name] = { error: error.message };
      }
    }
    
    // Deduplicate and finalize
    await this.deduplicateData();
    this.generateStatistics();
    
    logger.info(`🎉 Collection complete: ${this.victims.length} victims, ${this.threatActors.length} threat actors`);
    
    return {
      victims: this.victims,
      threatActors: this.threatActors,
      statistics: this.statistics
    };
  }

  /**
   * Parse Ransomware.live victim posts
   */
  async parseRansomwareLive(data, source) {
    const victims = [];
    const threatActors = new Set();
    
    if (!Array.isArray(data)) {
      logger.warn(`${source.name} returned non-array data`);
      return { victims: [], threatActors: [] };
    }
    
    for (const post of data) {
      try {
        // Extract victim data
        const victim = {
          company_name: post.victim || post.title,
          threat_group: post.group_name,
          discovered_date: post.published || post.discovered,
          post_title: post.post_title,
          post_url: post.post_url,
          leak_site: post.leak_site,
          confidence_score: this.confidenceScorer.scoreVictim({
            source: 'ransomware.live',
            hasConfirmation: !!post.victim,
            hasLeakSite: !!post.leak_site
          }),
          source: 'ransomware.live',
          metadata: post
        };
        
        // Skip test data
        if (this.confidenceScorer.isTestData(victim.company_name)) {
          continue;
        }
        
        victims.push(victim);
        threatActors.add(post.group_name);
        
      } catch (error) {
        logger.warn(`Error parsing ransomware.live victim:`, error.message);
      }
    }
    
    this.victims.push(...victims);
    return { victims, threatActors: Array.from(threatActors) };
  }

  /**
   * Parse Ransomware.live threat group data  
   */
  async parseRansomwareLiveGroups(data, source) {
    const threatActors = [];
    
    if (!Array.isArray(data)) {
      logger.warn(`${source.name} returned non-array data`);
      return { victims: [], threatActors: [] };
    }
    
    for (const group of data) {
      try {
        // Extract active leak sites
        const activeLocations = group.locations?.filter(loc => loc.available) || [];
        const allLocations = group.locations || [];
        
        const actor = {
          group_name: group.name,
          aliases: group.altname ? [group.altname] : [],
          status: activeLocations.length > 0 ? 'active' : (group.meta?.includes('seized') ? 'seized' : 'inactive'),
          leak_sites: allLocations.map(loc => ({
            url: loc.slug || loc.fqdn,
            title: loc.title,
            available: loc.available,
            type: loc.type,
            last_seen: loc.lastscrape
          })),
          description: group.description,
          extensions: group.extensions || [],
          btc_addresses: group.btc_address || [],
          tools_used: group.tools || [],
          first_observed: null, // Not provided in API
          last_activity: activeLocations.length > 0 ? 
            Math.max(...activeLocations.map(loc => new Date(loc.lastscrape).getTime())) : null,
          confidence_score: this.confidenceScorer.scoreThreatActor({
            source: 'ransomware.live',
            hasVictims: activeLocations.length > 0,
            hasLeakSite: allLocations.length > 0,
            hasDescription: !!group.description
          }),
          source: 'ransomware.live',
          metadata: group
        };
        
        // Convert last_activity back to ISO string if it exists
        if (actor.last_activity) {
          actor.last_activity = new Date(actor.last_activity).toISOString();
        }
        
        threatActors.push(actor);
        
      } catch (error) {
        logger.warn(`Error parsing ransomware.live group: ${group.name}:`, error.message);
      }
    }
    
    logger.info(`✅ Parsed ${threatActors.length} threat actors from ransomware.live`);
    this.threatActors.push(...threatActors);
    return { victims: [], threatActors };
  }

  /**
   * Parse RansomWatch GitHub data
   */
  async parseRansomWatch(data, source) {
    // Similar to parseRansomwareLive but adapted for RansomWatch format
    const victims = [];
    const threatActors = new Set();
    
    if (!Array.isArray(data)) {
      return { victims: [], threatActors: [] };
    }
    
    for (const post of data) {
      try {
        const victim = {
          company_name: post.victim,
          threat_group: post.group_name,
          discovered_date: post.discovered,
          post_title: post.post_title,
          post_url: post.post_url,
          confidence_score: this.confidenceScorer.scoreVictim({
            source: 'ransomwatch',
            hasConfirmation: !!post.victim
          }),
          source: 'ransomwatch',
          metadata: post
        };
        
        if (this.confidenceScorer.isTestData(victim.company_name)) {
          continue;
        }
        
        victims.push(victim);
        threatActors.add(post.group_name);
        
      } catch (error) {
        logger.warn(`Error parsing RansomWatch victim:`, error.message);
      }
    }
    
    this.victims.push(...victims);
    return { victims, threatActors: Array.from(threatActors) };
  }

  /**
   * Parse comprehensive ransomware tracking spreadsheet
   */
  async parseComprehensiveSheet(csvData, source) {
    const threatActors = [];
    
    try {
      // Parse CSV data (simplified - would need proper CSV parser)
      const lines = csvData.split('\n');
      const headers = lines[0].split(',');
      
      for (let i = 1; i < lines.length; i++) {
        const row = lines[i].split(',');
        if (row.length < 2) continue;
        
        const actor = {
          group_name: row[0]?.trim(),
          status: row[1]?.trim() || 'unknown',
          leak_sites: row[2]?.split(';') || [],
          contact_methods: row[3]?.split(';') || [],
          confidence_score: 85, // High confidence from comprehensive source
          source: 'comprehensive-sheet',
          metadata: {
            row_data: row,
            headers: headers
          }
        };
        
        if (actor.group_name && actor.group_name !== '') {
          threatActors.push(actor);
        }
      }
      
    } catch (error) {
      logger.warn(`Error parsing comprehensive sheet:`, error.message);
    }
    
    this.threatActors.push(...threatActors);
    return { victims: [], threatActors };
  }

  /**
   * Remove duplicates across sources
   */
  async deduplicateData() {
    // Deduplicate victims by company name + threat group
    const victimMap = new Map();
    for (const victim of this.victims) {
      const key = `${victim.company_name}-${victim.threat_group}`.toLowerCase();
      if (!victimMap.has(key) || victim.confidence_score > victimMap.get(key).confidence_score) {
        victimMap.set(key, victim);
      }
    }
    this.victims = Array.from(victimMap.values());
    
    // Deduplicate threat actors by group name
    const actorMap = new Map();
    for (const actor of this.threatActors) {
      const key = actor.group_name.toLowerCase();
      if (!actorMap.has(key) || actor.confidence_score > actorMap.get(key).confidence_score) {
        actorMap.set(key, actor);
      }
    }
    this.threatActors = Array.from(actorMap.values());
  }

  /**
   * Generate comprehensive statistics
   */
  generateStatistics() {
    this.statistics.totalVictims = this.victims.length;
    this.statistics.totalThreatActors = this.threatActors.length;
    
    // Industry breakdown
    for (const victim of this.victims) {
      const industry = victim.industry || 'unknown';
      this.statistics.industryBreakdown[industry] = (this.statistics.industryBreakdown[industry] || 0) + 1;
    }
    
    // Country breakdown  
    for (const victim of this.victims) {
      const country = victim.country || 'unknown';
      this.statistics.countryBreakdown[country] = (this.statistics.countryBreakdown[country] || 0) + 1;
    }
    
    // Top 5 threat groups by victim count
    const groupCounts = {};
    for (const victim of this.victims) {
      groupCounts[victim.threat_group] = (groupCounts[victim.threat_group] || 0) + 1;
    }
    
    this.statistics.top5Groups = Object.entries(groupCounts)
      .sort(([,a], [,b]) => b - a)
      .slice(0, 5)
      .map(([group, count]) => ({ group, victims: count }));
  }

  /**
   * Get current statistics
   */
  getStatistics() {
    return this.statistics;
  }
}