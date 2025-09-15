#!/usr/bin/env node

/**
 * Victim-Focused Analysis
 * Shows groups with actual victim data, activity patterns, and industry targeting
 * Addresses user's request for "victims and counts, targeted verticals by group, activity surges, patterns"
 */

import { config } from 'dotenv';
import { SupabaseClient } from '../src/database/supabase-client.js';

config({ path: '.env.local' });

class VictimFocusedAnalyzer {
  constructor() {
    this.supabase = null;
    this.threatActors = [];
    this.activeGroups = [];
    this.victimGroups = [];
  }

  async initialize() {
    this.supabase = new SupabaseClient();
    await this.supabase.initialize();
  }

  async analyzeVictimIntelligence() {
    console.log('🎯 VICTIM-FOCUSED THREAT ACTOR ANALYSIS\n');
    
    await this.initialize();
    
    // Get all threat actors
    const { data: actors, error } = await this.supabase.client
      .from('threat_actors')
      .select('*')
      .order('group_name');
    
    if (error) throw error;
    
    this.threatActors = actors;
    
    // Filter groups with victim data
    this.victimGroups = actors.filter(actor => {
      const victimCount = actor.metadata?.victim_count || 0;
      return victimCount > 0;
    });
    
    // Filter active groups (last activity within 90 days)
    const ninetyDaysAgo = new Date(Date.now() - 90 * 24 * 60 * 60 * 1000);
    this.activeGroups = actors.filter(actor => {
      if (!actor.last_activity) return false;
      return new Date(actor.last_activity) > ninetyDaysAgo;
    });
    
    console.log('📊 SUMMARY STATISTICS:');
    console.log('=======================');
    console.log(`Total Threat Actors: ${actors.length}`);
    console.log(`Groups with Victim Data: ${this.victimGroups.length}`);
    console.log(`Active Groups (90 days): ${this.activeGroups.length}`);
    console.log(`Coverage: ${Math.round(this.victimGroups.length / actors.length * 100)}% have victim intelligence\n`);
    
    await this.analyzeVictimCounts();
    await this.analyzeIndustryTargeting();
    await this.analyzeActivityPatterns();
    await this.analyzeGeographicTargeting();
    await this.identifyThreatTrends();
  }

  async analyzeVictimCounts() {
    console.log('🏆 TOP THREAT ACTORS BY VICTIM COUNT:');
    console.log('======================================');
    
    const sortedByVictims = this.victimGroups
      .sort((a, b) => (b.metadata?.victim_count || 0) - (a.metadata?.victim_count || 0))
      .slice(0, 20);
    
    for (let i = 0; i < sortedByVictims.length; i++) {
      const actor = sortedByVictims[i];
      const victimCount = actor.metadata?.victim_count || 0;
      const activeSites = actor.metadata?.active_sites || 0;
      const status = actor.status || 'unknown';
      
      console.log(`   ${String(i + 1).padStart(2)}. ${actor.group_name.padEnd(15)} - ${victimCount.toString().padStart(4)} victims (${status}, ${activeSites} active sites)`);
    }
    
    // Victim distribution analysis
    console.log('\n📈 VICTIM COUNT DISTRIBUTION:');
    console.log('=============================');
    const distributions = {
      '500+ victims': this.victimGroups.filter(a => (a.metadata?.victim_count || 0) >= 500).length,
      '100-499 victims': this.victimGroups.filter(a => {
        const count = a.metadata?.victim_count || 0;
        return count >= 100 && count < 500;
      }).length,
      '50-99 victims': this.victimGroups.filter(a => {
        const count = a.metadata?.victim_count || 0;
        return count >= 50 && count < 100;
      }).length,
      '10-49 victims': this.victimGroups.filter(a => {
        const count = a.metadata?.victim_count || 0;
        return count >= 10 && count < 50;
      }).length,
      '1-9 victims': this.victimGroups.filter(a => {
        const count = a.metadata?.victim_count || 0;
        return count >= 1 && count < 10;
      }).length
    };
    
    for (const [range, count] of Object.entries(distributions)) {
      console.log(`   ${range.padEnd(20)}: ${count} groups`);
    }
    console.log('');
  }

  async analyzeIndustryTargeting() {
    console.log('🎯 INDUSTRY TARGETING ANALYSIS:');
    console.log('=================================');
    
    const globalIndustryTargets = {};
    const groupIndustryProfiles = {};
    
    for (const actor of this.victimGroups) {
      if (actor.target_industries && actor.target_industries.length > 0) {
        groupIndustryProfiles[actor.group_name] = [];
        
        for (const industryStr of actor.target_industries) {
          try {
            const industry = JSON.parse(industryStr);
            if (industry.name && industry.count) {
              groupIndustryProfiles[actor.group_name].push(industry);
              globalIndustryTargets[industry.name] = (globalIndustryTargets[industry.name] || 0) + industry.count;
            }
          } catch (e) {
            // Skip malformed entries
          }
        }
      }
    }
    
    // Global industry targeting
    console.log('📊 Most Targeted Industries Globally:');
    const sortedIndustries = Object.entries(globalIndustryTargets)
      .sort(([,a], [,b]) => b - a)
      .slice(0, 10)
      .filter(([name]) => name !== 'Not Found'); // Filter out "Not Found" entries
    
    for (const [industry, count] of sortedIndustries) {
      console.log(`   ${industry.padEnd(30)}: ${count} victims`);
    }
    
    // Groups with specialized targeting
    console.log('\n🔍 Groups with Specialized Industry Targeting:');
    const specializedGroups = Object.entries(groupIndustryProfiles)
      .filter(([name, industries]) => industries.length > 0)
      .slice(0, 10);
    
    for (const [groupName, industries] of specializedGroups) {
      const topIndustry = industries[0]; // First is highest count
      console.log(`   ${groupName.padEnd(15)}: Primarily targets ${topIndustry.name} (${topIndustry.count} victims)`);
    }
    console.log('');
  }

  async analyzeActivityPatterns() {
    console.log('📅 ACTIVITY PATTERN ANALYSIS:');
    console.log('==============================');
    
    // Recent activity (30 days)
    const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
    const recentlyActive = this.victimGroups.filter(actor => {
      if (!actor.last_activity) return false;
      return new Date(actor.last_activity) > thirtyDaysAgo;
    });
    
    console.log(`🔥 Recently Active Groups (30 days): ${recentlyActive.length}`);
    for (const actor of recentlyActive.slice(0, 10)) {
      const lastActivity = new Date(actor.last_activity).toLocaleDateString();
      const victimCount = actor.metadata?.victim_count || 0;
      console.log(`   ${actor.group_name.padEnd(15)} - Last active: ${lastActivity} (${victimCount} victims)`);
    }
    
    // Activity by year
    console.log('\n📈 First Observed by Year:');
    const yearActivity = {};
    for (const actor of this.victimGroups) {
      if (actor.first_observed) {
        const year = new Date(actor.first_observed).getFullYear();
        yearActivity[year] = (yearActivity[year] || 0) + 1;
      }
    }
    
    const sortedYears = Object.entries(yearActivity)
      .sort(([a], [b]) => parseInt(b) - parseInt(a))
      .slice(0, 10);
    
    for (const [year, count] of sortedYears) {
      console.log(`   ${year}: ${count} new groups appeared`);
    }
    console.log('');
  }

  async analyzeGeographicTargeting() {
    console.log('🌍 GEOGRAPHIC TARGETING ANALYSIS:');
    console.log('==================================');
    
    const globalCountryTargets = {};
    
    for (const actor of this.victimGroups) {
      if (actor.target_countries && actor.target_countries.length > 0) {
        for (const countryStr of actor.target_countries) {
          try {
            const country = JSON.parse(countryStr);
            if (country.name && country.count) {
              globalCountryTargets[country.name] = (globalCountryTargets[country.name] || 0) + country.count;
            }
          } catch (e) {
            // Skip malformed entries
          }
        }
      }
    }
    
    console.log('📊 Most Targeted Countries:');
    const sortedCountries = Object.entries(globalCountryTargets)
      .sort(([,a], [,b]) => b - a)
      .slice(0, 15);
    
    for (const [country, count] of sortedCountries) {
      console.log(`   ${country.padEnd(12)}: ${count} victims`);
    }
    console.log('');
  }

  async identifyThreatTrends() {
    console.log('📊 THREAT INTELLIGENCE TRENDS:');
    console.log('===============================');
    
    // Active vs inactive analysis
    const statusCounts = {};
    for (const actor of this.victimGroups) {
      const status = actor.status || 'unknown';
      statusCounts[status] = (statusCounts[status] || 0) + 1;
    }
    
    console.log('Status Distribution (Groups with Victims):');
    for (const [status, count] of Object.entries(statusCounts)) {
      console.log(`   ${status.toUpperCase().padEnd(10)}: ${count} groups`);
    }
    
    // Sophistication analysis
    console.log('\\nSophistication Levels (Groups with Victims):');
    const sophisticationCounts = {};
    for (const actor of this.victimGroups) {
      const level = actor.sophistication_level || 'unknown';
      sophisticationCounts[level] = (sophisticationCounts[level] || 0) + 1;
    }
    
    for (const [level, count] of Object.entries(sophisticationCounts)) {
      console.log(`   ${level.toUpperCase().padEnd(10)}: ${count} groups`);
    }
    
    // High-value targets (groups with 100+ victims and active status)
    const highValueTargets = this.victimGroups.filter(actor => {
      const victimCount = actor.metadata?.victim_count || 0;
      return victimCount >= 100 && actor.status === 'active';
    });
    
    console.log(`\\n🚨 HIGH-PRIORITY THREATS (Active groups with 100+ victims): ${highValueTargets.length}`);
    for (const actor of highValueTargets) {
      const victimCount = actor.metadata?.victim_count || 0;
      const activeSites = actor.metadata?.active_sites || 0;
      console.log(`   ${actor.group_name.padEnd(15)} - ${victimCount} victims, ${activeSites} active infrastructure`);
    }
    
    console.log('\\n✅ Victim-focused analysis complete!');
  }
}

async function main() {
  const analyzer = new VictimFocusedAnalyzer();
  await analyzer.analyzeVictimIntelligence();
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch(error => {
    console.error('Analysis failed:', error);
    process.exit(1);
  });
}

export { VictimFocusedAnalyzer };