#!/usr/bin/env node

/**
 * ENHANCED RANSOMWARE COLLECTOR
 * Properly extracts victim counts, temporal data, and industry targeting from ransomware.live
 * Addresses user's requirement for "active, last activity, victims and counts, targeted verticals"
 */

import { config } from 'dotenv';
import axios from 'axios';
import { SupabaseClient } from '../src/database/supabase-client.js';

config({ path: '.env.local' });

class EnhancedRansomwareCollector {
  constructor() {
    this.supabase = null;
    this.groupsData = [];
    this.postsData = [];
    this.enhancedActors = [];
  }

  async initialize() {
    this.supabase = new SupabaseClient();
    await this.supabase.initialize();
  }

  /**
   * Main collection method - gets comprehensive ransomware intelligence
   */
  async collectComprehensiveData() {
    console.log('🚀 ENHANCED RANSOMWARE COLLECTION STARTING...\n');
    
    try {
      await this.initialize();
      
      // Step 1: Get groups data
      await this.fetchGroupsData();
      
      // Step 2: Get victim posts data
      await this.fetchVictimPosts();
      
      // Step 3: Correlate and enhance data
      await this.correlateGroupsWithVictims();
      
      // Step 4: Analyze temporal patterns
      await this.analyzeTemporalPatterns();
      
      // Step 5: Analyze industry targeting
      await this.analyzeIndustryTargeting();
      
      // Step 6: Update database with enhanced data
      await this.updateDatabaseWithEnhancedData();
      
      // Step 7: Generate comprehensive report
      await this.generateComprehensiveReport();
      
      console.log('\n✅ ENHANCED COLLECTION COMPLETE!');
      
    } catch (error) {
      console.error('❌ Enhanced collection failed:', error);
      throw error;
    }
  }

  /**
   * Fetch groups data from ransomware.live
   */
  async fetchGroupsData() {
    console.log('📊 Fetching groups data...');
    
    const response = await axios.get('https://api.ransomware.live/groups', {
      timeout: 30000,
      headers: { 'User-Agent': 'Dolon-ThreatIntel/1.0' }
    });
    
    this.groupsData = response.data;
    console.log(`✅ Retrieved ${this.groupsData.length} threat groups\n`);
  }

  /**
   * Fetch victim posts from the correct endpoint
   */
  async fetchVictimPosts() {
    console.log('🎯 Fetching victim posts data...');
    
    const response = await axios.get('https://data.ransomware.live/posts.json', {
      timeout: 60000,
      headers: { 'User-Agent': 'Dolon-ThreatIntel/1.0' }
    });
    
    this.postsData = response.data;
    console.log(`✅ Retrieved ${this.postsData.length} victim posts\n`);
  }

  /**
   * Correlate groups with victim counts and activity
   */
  async correlateGroupsWithVictims() {
    console.log('🔗 Correlating groups with victim data...');
    
    // Count victims per group
    const victimCounts = {};
    const firstActivity = {};
    const lastActivity = {};
    const industryTargeting = {};
    const countryTargeting = {};
    
    for (const post of this.postsData) {
      const groupName = post.group_name;
      if (!groupName) continue;
      
      // Count victims
      victimCounts[groupName] = (victimCounts[groupName] || 0) + 1;
      
      // Track temporal data
      const discovered = new Date(post.discovered);
      const published = new Date(post.published);
      
      if (!firstActivity[groupName] || discovered < firstActivity[groupName]) {
        firstActivity[groupName] = discovered;
      }
      if (!lastActivity[groupName] || published > lastActivity[groupName]) {
        lastActivity[groupName] = published;
      }
      
      // Track industry targeting
      if (post.activity) {
        if (!industryTargeting[groupName]) industryTargeting[groupName] = {};
        industryTargeting[groupName][post.activity] = (industryTargeting[groupName][post.activity] || 0) + 1;
      }
      
      // Track country targeting
      if (post.country) {
        if (!countryTargeting[groupName]) countryTargeting[groupName] = {};
        countryTargeting[groupName][post.country] = (countryTargeting[groupName][post.country] || 0) + 1;
      }
    }
    
    // Enhance group data
    for (const group of this.groupsData) {
      const groupName = group.name;
      const activeLocations = group.locations?.filter(loc => loc.available) || [];
      
      const enhancedActor = {
        group_name: groupName,
        aliases: group.altname ? [group.altname] : [],
        status: this.determineStatus(group, activeLocations),
        victim_count: victimCounts[groupName] || 0,
        first_observed: firstActivity[groupName] ? firstActivity[groupName].toISOString() : null,
        last_activity: lastActivity[groupName] ? lastActivity[groupName].toISOString() : 
                      (activeLocations.length > 0 ? activeLocations[0].lastscrape : null),
        description: group.description || null,
        leak_sites: group.locations?.map(loc => loc.slug || loc.fqdn).filter(Boolean) || [],
        active_sites: activeLocations.length,
        extensions: group.extensions || [],
        btc_addresses: group.btc_address || [],
        tools_used: group.tools || [],
        primary_industries: this.getTopTargets(industryTargeting[groupName], 5),
        primary_countries: this.getTopTargets(countryTargeting[groupName], 5),
        confidence_score: this.calculateConfidenceScore(group, victimCounts[groupName] || 0),
        sophistication_level: this.determineSophistication(group, victimCounts[groupName] || 0),
        primary_motivation: 'financial',
        source: 'ransomware.live-enhanced',
        metadata: {
          captcha_protected: group.captcha || false,
          javascript_render: group.javascript_render || false,
          total_locations: group.locations?.length || 0,
          industry_breakdown: industryTargeting[groupName] || {},
          country_breakdown: countryTargeting[groupName] || {},
          original_data: group
        }
      };
      
      this.enhancedActors.push(enhancedActor);
    }
    
    console.log(`✅ Enhanced ${this.enhancedActors.length} threat actors with victim data\n`);
  }

  /**
   * Determine group status based on activity and infrastructure
   */
  determineStatus(group, activeLocations) {
    if (group.meta?.toLowerCase().includes('seized') || 
        group.locations?.some(loc => loc.title?.toLowerCase().includes('seized'))) {
      return 'seized';
    }
    
    if (activeLocations.length > 0) {
      return 'active';
    }
    
    // Check recent activity (last 90 days)
    const ninetyDaysAgo = new Date(Date.now() - 90 * 24 * 60 * 60 * 1000);
    const hasRecentActivity = group.locations?.some(loc => 
      loc.lastscrape && new Date(loc.lastscrape) > ninetyDaysAgo
    );
    
    return hasRecentActivity ? 'dormant' : 'inactive';
  }

  /**
   * Get top targets from targeting data
   */
  getTopTargets(targeting, limit = 5) {
    if (!targeting) return [];
    
    return Object.entries(targeting)
      .sort(([,a], [,b]) => b - a)
      .slice(0, limit)
      .map(([target, count]) => ({ name: target, count }));
  }

  /**
   * Calculate confidence score based on data richness
   */
  calculateConfidenceScore(group, victimCount) {
    let score = 60; // Base score
    
    if (victimCount > 0) score += 20;
    if (victimCount > 10) score += 10;
    if (victimCount > 100) score += 5;
    
    if (group.description) score += 5;
    if (group.locations?.length > 0) score += 10;
    if (group.locations?.some(loc => loc.available)) score += 10;
    
    return Math.min(score, 99);
  }

  /**
   * Determine sophistication level
   */
  determineSophistication(group, victimCount) {
    if (victimCount > 500 || (group.tools?.length > 3)) return 'high';
    if (victimCount > 50 || (group.locations?.length > 5)) return 'medium';
    return 'low';
  }

  /**
   * Analyze temporal patterns
   */
  async analyzeTemporalPatterns() {
    console.log('📅 Analyzing temporal patterns...');
    
    const activityByYear = {};
    const activityByMonth = {};
    const recentActivity = [];
    
    const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
    
    for (const actor of this.enhancedActors) {
      if (actor.first_observed) {
        const year = new Date(actor.first_observed).getFullYear();
        activityByYear[year] = (activityByYear[year] || 0) + 1;
      }
      
      if (actor.last_activity) {
        const lastActivity = new Date(actor.last_activity);
        const yearMonth = `${lastActivity.getFullYear()}-${String(lastActivity.getMonth() + 1).padStart(2, '0')}`;
        activityByMonth[yearMonth] = (activityByMonth[yearMonth] || 0) + 1;
        
        if (lastActivity > thirtyDaysAgo) {
          recentActivity.push({
            group: actor.group_name,
            last_activity: actor.last_activity,
            victim_count: actor.victim_count
          });
        }
      }
    }
    
    console.log('📊 Temporal Analysis Results:');
    console.log(`   🎯 Groups with recent activity (30 days): ${recentActivity.length}`);
    console.log(`   📈 Peak year for new groups: ${Object.entries(activityByYear).sort(([,a], [,b]) => b - a)[0]?.[0] || 'Unknown'}`);
    console.log(`   🔥 Most active recent month: ${Object.entries(activityByMonth).sort(([,a], [,b]) => b - a)[0]?.[0] || 'Unknown'}\n`);
  }

  /**
   * Analyze industry targeting patterns
   */
  async analyzeIndustryTargeting() {
    console.log('🎯 Analyzing industry targeting patterns...');
    
    const globalIndustryTargeting = {};
    const industryByGroup = {};
    
    for (const actor of this.enhancedActors) {
      if (actor.primary_industries?.length > 0) {
        industryByGroup[actor.group_name] = actor.primary_industries;
        
        for (const industry of actor.primary_industries) {
          globalIndustryTargeting[industry.name] = (globalIndustryTargeting[industry.name] || 0) + industry.count;
        }
      }
    }
    
    const topIndustries = Object.entries(globalIndustryTargeting)
      .sort(([,a], [,b]) => b - a)
      .slice(0, 10);
    
    console.log('📊 Top Targeted Industries:');
    for (const [industry, count] of topIndustries) {
      console.log(`   ${industry}: ${count} victims`);
    }
    console.log('');
  }

  /**
   * Update database with enhanced data
   */
  async updateDatabaseWithEnhancedData() {
    console.log('💾 Updating database with enhanced data...');
    
    let insertedCount = 0;
    let updatedCount = 0;
    
    for (const actor of this.enhancedActors) {
      try {
        // Try to insert or update
        const result = await this.supabase.insertThreatActor(actor);
        if (result) {
          insertedCount++;
        }
      } catch (error) {
        if (error.message.includes('duplicate') || error.code === '23505') {
          // Update existing record
          try {
            await this.supabase.updateThreatActor(actor.group_name, actor);
            updatedCount++;
          } catch (updateError) {
            console.warn(`Failed to update ${actor.group_name}: ${updateError.message}`);
          }
        } else {
          console.warn(`Failed to process ${actor.group_name}: ${error.message}`);
        }
      }
    }
    
    console.log(`✅ Database update complete: ${insertedCount} inserted, ${updatedCount} updated\n`);
  }

  /**
   * Generate comprehensive report
   */
  async generateComprehensiveReport() {
    console.log('📋 COMPREHENSIVE RANSOMWARE INTELLIGENCE REPORT');
    console.log('================================================\n');
    
    // Overall statistics
    const totalGroups = this.enhancedActors.length;
    const activeGroups = this.enhancedActors.filter(a => a.status === 'active').length;
    const totalVictims = this.enhancedActors.reduce((sum, a) => sum + a.victim_count, 0);
    
    console.log('📊 Overall Statistics:');
    console.log(`   👥 Total Groups: ${totalGroups}`);
    console.log(`   ✅ Active Groups: ${activeGroups} (${Math.round(activeGroups/totalGroups*100)}%)`);
    console.log(`   🎯 Total Victims: ${totalVictims}`);
    console.log(`   📈 Average Victims per Group: ${Math.round(totalVictims/totalGroups)}\n`);
    
    // Top 15 groups by victim count
    const topGroups = this.enhancedActors
      .sort((a, b) => b.victim_count - a.victim_count)
      .slice(0, 15);
    
    console.log('🏆 Top 15 Groups by Victim Count:');
    for (let i = 0; i < topGroups.length; i++) {
      const group = topGroups[i];
      console.log(`   ${String(i + 1).padStart(2)}. ${group.group_name}: ${group.victim_count} victims (${group.status})`);
    }
    
    // Activity status breakdown
    const statusBreakdown = {};
    for (const actor of this.enhancedActors) {
      statusBreakdown[actor.status] = (statusBreakdown[actor.status] || 0) + 1;
    }
    
    console.log('\n📈 Status Breakdown:');
    for (const [status, count] of Object.entries(statusBreakdown)) {
      console.log(`   ${status.toUpperCase()}: ${count} groups`);
    }
    
    console.log('\n✅ Enhanced ransomware intelligence collection complete!');
  }
}

async function main() {
  const collector = new EnhancedRansomwareCollector();
  await collector.collectComprehensiveData();
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch(error => {
    console.error('❌ Collection failed:', error);
    process.exit(1);
  });
}

export { EnhancedRansomwareCollector };