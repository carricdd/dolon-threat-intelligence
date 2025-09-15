#!/usr/bin/env node

/**
 * Discover Missing Threat Actors - Find groups ransomware.live doesn't track
 * Cross-references multiple sources to find coverage gaps
 */

import { config } from 'dotenv';
import axios from 'axios';
import { SupabaseClient } from '../src/database/supabase-client.js';

config({ path: '.env.local' });

class ThreatActorDiscovery {
  constructor() {
    this.knownActors = new Set(); // From ransomware.live
    this.discoveredActors = new Map(); // New actors found
    this.sources = [
      {
        name: 'RansomLook GitHub',
        url: 'https://api.github.com/repos/RansomLook/RansomLook/contents/data',
        type: 'github-directory',
        parser: 'parseRansomLookDirectory'
      },
      {
        name: 'APTNotes Data',
        url: 'https://raw.githubusercontent.com/aptnotes/data/master/APTnotes.json',
        type: 'json',
        parser: 'parseAPTNotes'
      },
      {
        name: 'Infoblox Threat Intel',
        url: 'https://api.github.com/repos/infobloxopen/threat-intelligence/contents',
        type: 'github-directory', 
        parser: 'parseInfobloxThreatIntel'
      },
      {
        name: 'MISP Galaxy Ransomware',
        url: 'https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/ransomware.json',
        type: 'json',
        parser: 'parseMISPRansomware'
      },
      {
        name: 'Comprehensive Spreadsheet CSV',
        url: 'https://docs.google.com/spreadsheets/d/1TWS238xacAto-fLKh1n5uTsdijWdCEsGIM0Y0Hvmc5g/export?format=csv',
        type: 'csv',
        parser: 'parseComprehensiveCSV'
      }
    ];
  }

  async discoverMissingActors() {
    console.log('🔍 DISCOVERING MISSING THREAT ACTORS...\n');
    
    // Step 1: Get known actors from ransomware.live
    await this.loadKnownActors();
    
    // Step 2: Discover from alternative sources
    await this.searchAlternateSources();
    
    // Step 3: Analyze gaps and new findings
    await this.analyzeGaps();
    
    // Step 4: Push new actors to database
    await this.pushDiscoveredActors();
  }

  async loadKnownActors() {
    console.log('📋 Loading known actors from ransomware.live...');
    
    try {
      const response = await axios.get('https://api.ransomware.live/v1/groups');
      
      for (const group of response.data) {
        this.knownActors.add(group.name.toLowerCase());
        if (group.altname) {
          this.knownActors.add(group.altname.toLowerCase());
        }
      }
      
      console.log(`   ✅ Loaded ${this.knownActors.size} known actor names\n`);
      
    } catch (error) {
      console.error('Failed to load known actors:', error.message);
    }
  }

  async searchAlternateSources() {
    console.log('🔍 Searching alternative sources for missing actors...\n');
    
    for (const source of this.sources) {
      try {
        console.log(`📡 Checking ${source.name}...`);
        
        const response = await axios.get(source.url, {
          timeout: 15000,
          headers: { 'User-Agent': 'Dolon-ThreatIntel-Discovery/1.0' }
        });
        
        const parser = this[source.parser];
        if (parser) {
          const results = await parser.call(this, response.data, source);
          console.log(`   ✅ Found ${results.newActors} new actors, ${results.confirmed} already known`);
        }
        
        // Rate limiting
        await new Promise(resolve => setTimeout(resolve, 2000));
        
      } catch (error) {
        console.log(`   ❌ Failed: ${error.message}`);
      }
    }
  }

  async parseAPTNotes(data, source) {
    let newActors = 0;
    let confirmed = 0;
    
    if (!Array.isArray(data)) return { newActors, confirmed };
    
    for (const note of data) {
      try {
        // Extract threat actor names from filenames and metadata
        const filename = note.filename || '';
        const title = note.title || '';
        const text = `${filename} ${title}`.toLowerCase();
        
        // Look for APT/ransomware indicators
        const aptMatches = text.match(/apt\d+|lazarus|cozy bear|fancy bear|carbanak|silence|fin\d+/gi) || [];
        const ransomMatches = text.match(/(\w+)\s?(ransomware|locker|crypt)/gi) || [];
        
        const allMatches = [...aptMatches, ...ransomMatches];
        
        for (const match of allMatches) {
          const actorName = match.toLowerCase().replace(/ransomware|locker|crypt/g, '').trim();
          
          if (actorName.length > 2) {
            if (!this.knownActors.has(actorName)) {
              if (!this.discoveredActors.has(actorName)) {
                this.discoveredActors.set(actorName, {
                  group_name: actorName,
                  aliases: [],
                  status: 'unknown',
                  source: source.name,
                  confidence_score: 60,
                  discovery_method: 'apt_notes_analysis',
                  metadata: {
                    found_in: note.filename,
                    title: note.title,
                    date: note.date
                  }
                });
                newActors++;
              }
            } else {
              confirmed++;
            }
          }
        }
        
      } catch (error) {
        // Skip invalid entries
      }
    }
    
    return { newActors, confirmed };
  }

  async parseMISPRansomware(data, source) {
    let newActors = 0;
    let confirmed = 0;
    
    if (!data.values) return { newActors, confirmed };
    
    for (const cluster of data.values) {
      try {
        const actorName = cluster.value?.toLowerCase();
        const aliases = cluster.meta?.synonyms || [];
        
        if (actorName && actorName.length > 2) {
          if (!this.knownActors.has(actorName)) {
            this.discoveredActors.set(actorName, {
              group_name: actorName,
              aliases: aliases,
              status: 'active',
              source: source.name,
              confidence_score: 85,
              discovery_method: 'misp_galaxy',
              description: cluster.description,
              metadata: {
                misp_cluster: cluster,
                galaxy: 'ransomware'
              }
            });
            newActors++;
          } else {
            confirmed++;
          }
        }
        
      } catch (error) {
        // Skip invalid entries
      }
    }
    
    return { newActors, confirmed };
  }

  async parseComprehensiveCSV(csvData, source) {
    let newActors = 0;
    let confirmed = 0;
    
    try {
      const lines = csvData.split('\n');
      
      for (let i = 1; i < lines.length; i++) { // Skip header
        const row = lines[i].split(',');
        if (row.length < 2) continue;
        
        const actorName = row[0]?.trim().toLowerCase();
        const status = row[1]?.trim() || 'unknown';
        const leakSites = row[2]?.split(';') || [];
        
        if (actorName && actorName.length > 2 && actorName !== 'group name') {
          if (!this.knownActors.has(actorName)) {
            this.discoveredActors.set(actorName, {
              group_name: actorName,
              aliases: [],
              status: status.toLowerCase(),
              source: source.name,
              confidence_score: 90, // High confidence from comprehensive sheet
              discovery_method: 'comprehensive_spreadsheet',
              leak_sites: leakSites.filter(site => site.trim().length > 0),
              metadata: {
                spreadsheet_row: i,
                raw_data: row
              }
            });
            newActors++;
          } else {
            confirmed++;
          }
        }
      }
      
    } catch (error) {
      console.warn('Error parsing CSV:', error.message);
    }
    
    return { newActors, confirmed };
  }

  async parseRansomLookDirectory(data, source) {
    // Placeholder - would parse RansomLook directory structure
    // Looking for group-specific directories/files
    return { newActors: 0, confirmed: 0 };
  }

  async parseInfobloxThreatIntel(data, source) {
    // Placeholder - would parse Infoblox threat intel files
    return { newActors: 0, confirmed: 0 };
  }

  async analyzeGaps() {
    console.log('\n📊 GAP ANALYSIS RESULTS:\n');
    
    const totalDiscovered = this.discoveredActors.size;
    const highConfidence = Array.from(this.discoveredActors.values())
      .filter(actor => actor.confidence_score >= 80).length;
    
    console.log(`🎯 Discovery Summary:`);
    console.log(`   📈 New Actors Found: ${totalDiscovered}`);
    console.log(`   ✅ High Confidence: ${highConfidence}`);
    console.log(`   🔍 Known Actors: ${this.knownActors.size}`);
    console.log(`   📊 Total Coverage: ${this.knownActors.size + totalDiscovered} groups\n`);
    
    // Group by discovery method
    const byMethod = {};
    for (const actor of this.discoveredActors.values()) {
      byMethod[actor.discovery_method] = (byMethod[actor.discovery_method] || 0) + 1;
    }
    
    console.log('🔍 Discovery Methods:');
    for (const [method, count] of Object.entries(byMethod)) {
      console.log(`   ${method}: ${count} actors`);
    }
    
    // Show top discoveries
    const topActors = Array.from(this.discoveredActors.values())
      .sort((a, b) => b.confidence_score - a.confidence_score)
      .slice(0, 10);
    
    if (topActors.length > 0) {
      console.log('\n🏆 Top New Discoveries:');
      topActors.forEach((actor, index) => {
        console.log(`   ${index + 1}. ${actor.group_name} (${actor.confidence_score}% confidence, via ${actor.source})`);
      });
    }
  }

  async pushDiscoveredActors() {
    if (this.discoveredActors.size === 0) {
      console.log('\n💾 No new actors to push to database.\n');
      return;
    }
    
    console.log(`\n💾 Pushing ${this.discoveredActors.size} new actors to database...`);
    
    const supabase = new SupabaseClient();
    await supabase.initialize();
    
    let insertedCount = 0;
    
    for (const actor of this.discoveredActors.values()) {
      try {
        // Prepare data for Supabase schema
        const actorData = {
          group_name: actor.group_name,
          aliases: actor.aliases || [],
          status: actor.status,
          description: actor.description,
          confidence_score: actor.confidence_score,
          sophistication_level: actor.confidence_score >= 80 ? 'high' : 'medium',
          primary_motivation: 'financial',
          source: actor.source,
          metadata: {
            discovery_method: actor.discovery_method,
            discovery_date: new Date().toISOString(),
            ...actor.metadata
          }
        };
        
        await supabase.insertThreatActor(actorData);
        insertedCount++;
        
      } catch (error) {
        if (!error.message.includes('duplicate')) {
          console.warn(`Failed to insert ${actor.group_name}: ${error.message}`);
        }
      }
    }
    
    console.log(`✅ Successfully inserted ${insertedCount} new threat actors`);
    
    // Final database status
    const summary = await supabase.getDashboardSummary();
    console.log('\n📊 Updated Database Status:');
    console.log(`   👥 Total Threat Actors: ${summary.totalThreatActors}`);
    console.log(`   🎯 Coverage Gap Filled: ${insertedCount} additional groups`);
  }
}

async function main() {
  const discovery = new ThreatActorDiscovery();
  await discovery.discoverMissingActors();
  
  console.log('\n🎉 THREAT ACTOR DISCOVERY COMPLETE!');
  console.log('   📈 Enhanced coverage beyond ransomware.live');
  console.log('   🔍 Cross-referenced multiple intelligence sources');
  console.log('   💾 Updated database with new findings');
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}

export { ThreatActorDiscovery };