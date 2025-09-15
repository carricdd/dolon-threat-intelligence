#!/usr/bin/env node

/**
 * Analyze Threat Actors by Year and Victim Count
 * Queries the database and extracts timeline and victim data from metadata
 */

import { config } from 'dotenv';
import { SupabaseClient } from '../src/database/supabase-client.js';

config({ path: '.env.local' });

class ThreatActorAnalyzer {
  constructor() {
    this.supabase = null;
    this.threatActors = [];
  }

  async initialize() {
    this.supabase = new SupabaseClient();
    await this.supabase.initialize();
  }

  async analyzeThreatActors() {
    console.log('🔍 ANALYZING THREAT ACTORS BY YEAR AND VICTIM COUNT...\n');

    // Get all threat actors from database
    console.log('📊 Fetching all threat actors from database...');
    const { data: actors, error } = await this.supabase.client
      .from('threat_actors')
      .select('*')
      .order('group_name');

    if (error) {
      throw error;
    }

    this.threatActors = actors;
    console.log(`✅ Retrieved ${actors.length} threat actors\n`);

    // Analyze by year
    await this.analyzeByYear();

    // Analyze by victim count (from metadata)
    await this.analyzeByVictimCount();

    // Analyze by status and activity
    await this.analyzeByStatus();

    // Show top groups by confidence score
    await this.analyzeByConfidence();
  }

  async analyzeByYear() {
    console.log('📅 ANALYSIS BY YEAR OF FIRST OBSERVATION:');
    console.log('==========================================');

    const yearStats = {};
    const unknownYear = [];

    for (const actor of this.threatActors) {
      let year = 'Unknown';
      
      // Try to extract year from first_observed
      if (actor.first_observed) {
        year = new Date(actor.first_observed).getFullYear();
      } 
      // Try to extract from metadata
      else if (actor.metadata) {
        // Look for dates in metadata
        const metadata = actor.metadata;
        if (metadata.first_seen) {
          year = new Date(metadata.first_seen).getFullYear();
        } else if (metadata.created_at) {
          year = new Date(metadata.created_at).getFullYear();
        } else if (metadata.original_data && metadata.original_data.first_seen) {
          year = new Date(metadata.original_data.first_seen).getFullYear();
        }
      }
      
      if (year === 'Unknown') {
        unknownYear.push(actor.group_name);
      }
      
      if (!yearStats[year]) {
        yearStats[year] = [];
      }
      yearStats[year].push(actor.group_name);
    }

    // Sort and display
    const sortedYears = Object.keys(yearStats).sort((a, b) => {
      if (a === 'Unknown') return 1;
      if (b === 'Unknown') return -1;
      return parseInt(b) - parseInt(a);
    });

    for (const year of sortedYears) {
      console.log(`${year}: ${yearStats[year].length} groups`);
      if (yearStats[year].length <= 10) {
        console.log(`   Examples: ${yearStats[year].slice(0, 5).join(', ')}`);
      } else {
        console.log(`   Top groups: ${yearStats[year].slice(0, 5).join(', ')}...`);
      }
    }

    console.log(`\nNote: ${unknownYear.length} groups have unknown first observation dates\n`);
  }

  async analyzeByVictimCount() {
    console.log('🎯 ANALYSIS BY VICTIM COUNT:');
    console.log('=============================');

    const victimCounts = [];

    for (const actor of this.threatActors) {
      let victimCount = 0;
      
      // Try to extract victim count from metadata
      if (actor.metadata) {
        const metadata = actor.metadata;
        
        // Check various possible victim count fields
        if (metadata.victim_count) {
          victimCount = parseInt(metadata.victim_count) || 0;
        } else if (metadata.victims) {
          victimCount = Array.isArray(metadata.victims) ? metadata.victims.length : parseInt(metadata.victims) || 0;
        } else if (metadata.locations && Array.isArray(metadata.locations)) {
          // For ransomware.live data, active locations might indicate activity level
          victimCount = metadata.locations.filter(loc => loc.available).length;
        } else if (metadata.profile && Array.isArray(metadata.profile)) {
          victimCount = metadata.profile.length;
        } else if (metadata.original_data) {
          const original = metadata.original_data;
          if (original.victim_count) {
            victimCount = parseInt(original.victim_count) || 0;
          }
        }
      }

      victimCounts.push({
        group_name: actor.group_name,
        victim_count: victimCount,
        status: actor.status,
        confidence_score: actor.confidence_score,
        sophistication_level: actor.sophistication_level
      });
    }

    // Sort by victim count
    victimCounts.sort((a, b) => b.victim_count - a.victim_count);

    // Show top 20 by victim count
    console.log('🏆 Top 20 Groups by Victim Count:');
    const top20 = victimCounts.slice(0, 20);
    
    for (let i = 0; i < top20.length; i++) {
      const actor = top20[i];
      console.log(`${(i + 1).toString().padStart(2)}. ${actor.group_name} - ${actor.victim_count} victims (${actor.status}, ${actor.confidence_score}% confidence)`);
    }

    // Show distribution
    console.log('\n📊 Victim Count Distribution:');
    const distributions = {
      '100+ victims': victimCounts.filter(a => a.victim_count >= 100).length,
      '50-99 victims': victimCounts.filter(a => a.victim_count >= 50 && a.victim_count < 100).length,
      '10-49 victims': victimCounts.filter(a => a.victim_count >= 10 && a.victim_count < 50).length,
      '1-9 victims': victimCounts.filter(a => a.victim_count >= 1 && a.victim_count < 10).length,
      'No victims tracked': victimCounts.filter(a => a.victim_count === 0).length
    };

    for (const [range, count] of Object.entries(distributions)) {
      console.log(`   ${range}: ${count} groups`);
    }

    console.log('');
  }

  async analyzeByStatus() {
    console.log('📈 ANALYSIS BY STATUS:');
    console.log('======================');

    const statusCounts = {};
    
    for (const actor of this.threatActors) {
      const status = actor.status || 'unknown';
      if (!statusCounts[status]) {
        statusCounts[status] = [];
      }
      statusCounts[status].push(actor.group_name);
    }

    for (const [status, groups] of Object.entries(statusCounts)) {
      console.log(`${status.toUpperCase()}: ${groups.length} groups`);
      if (groups.length <= 5) {
        console.log(`   Groups: ${groups.join(', ')}`);
      } else {
        console.log(`   Examples: ${groups.slice(0, 5).join(', ')}...`);
      }
    }

    console.log('');
  }

  async analyzeByConfidence() {
    console.log('⭐ TOP 15 GROUPS BY CONFIDENCE SCORE:');
    console.log('=====================================');

    const sortedByConfidence = this.threatActors
      .sort((a, b) => b.confidence_score - a.confidence_score)
      .slice(0, 15);

    for (let i = 0; i < sortedByConfidence.length; i++) {
      const actor = sortedByConfidence[i];
      console.log(`${(i + 1).toString().padStart(2)}. ${actor.group_name} - ${actor.confidence_score}% confidence (${actor.status}, ${actor.sophistication_level})`);
    }

    console.log('');
  }

  async showRecentActivity() {
    console.log('🔄 RECENT ACTIVITY (Last 30 Days):');
    console.log('===================================');

    const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
    const recentActors = this.threatActors.filter(actor => {
      if (actor.last_activity) {
        return new Date(actor.last_activity) > thirtyDaysAgo;
      }
      if (actor.updated_at) {
        return new Date(actor.updated_at) > thirtyDaysAgo;
      }
      return false;
    });

    console.log(`Found ${recentActors.length} groups with activity in the last 30 days:`);
    
    for (const actor of recentActors.slice(0, 10)) {
      const lastActivity = actor.last_activity || actor.updated_at;
      console.log(`   ${actor.group_name} - Last seen: ${new Date(lastActivity).toLocaleDateString()}`);
    }

    if (recentActors.length === 0) {
      console.log('   No groups with recorded recent activity');
    }

    console.log('');
  }

  async generateSummary() {
    console.log('📋 SUMMARY STATISTICS:');
    console.log('=======================');
    console.log(`Total Threat Actors: ${this.threatActors.length}`);
    
    const activeCount = this.threatActors.filter(a => a.status === 'active').length;
    const inactiveCount = this.threatActors.filter(a => a.status === 'inactive').length;
    const seizedCount = this.threatActors.filter(a => a.status === 'seized').length;
    const unknownCount = this.threatActors.filter(a => a.status === 'unknown' || !a.status).length;

    console.log(`Active Groups: ${activeCount}`);
    console.log(`Inactive Groups: ${inactiveCount}`);
    console.log(`Seized Groups: ${seizedCount}`);
    console.log(`Unknown Status: ${unknownCount}`);

    const avgConfidence = (this.threatActors.reduce((sum, a) => sum + (a.confidence_score || 0), 0) / this.threatActors.length).toFixed(1);
    console.log(`Average Confidence Score: ${avgConfidence}%`);

    const sophisticationLevels = {};
    for (const actor of this.threatActors) {
      const level = actor.sophistication_level || 'unknown';
      sophisticationLevels[level] = (sophisticationLevels[level] || 0) + 1;
    }

    console.log('\nSophistication Levels:');
    for (const [level, count] of Object.entries(sophisticationLevels)) {
      console.log(`   ${level}: ${count} groups`);
    }
  }
}

async function main() {
  const analyzer = new ThreatActorAnalyzer();
  await analyzer.initialize();
  await analyzer.analyzeThreatActors();
  await analyzer.showRecentActivity();
  await analyzer.generateSummary();
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch(error => {
    console.error('Analysis failed:', error);
    process.exit(1);
  });
}

export { ThreatActorAnalyzer };