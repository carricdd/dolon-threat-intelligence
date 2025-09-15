#!/usr/bin/env node

/**
 * Collect ALL Victim Data - What you've been asking for
 * Gets comprehensive victim and threat actor data from ALL sources
 */

import { config } from 'dotenv';
import { RansomwareVictimCollector } from '../src/collectors/ransomware-victim-collector.js';
import { SupabaseClient } from '../src/database/supabase-client.js';
import { logger } from '../src/utils/logger.js';

// Load environment variables
config({ path: '.env.local' });

async function collectAllVictims() {
  console.log('🚀 Starting COMPREHENSIVE victim and threat actor collection...\n');
  
  try {
    // Initialize collector
    console.log('🔧 Step 1: Initializing ransomware victim collector...');
    const collector = new RansomwareVictimCollector();
    
    // Collect ALL data
    console.log('📡 Step 2: Collecting from ALL victim tracking sources...');
    console.log('   📊 Sources: ransomware.live, RansomWatch, comprehensive spreadsheet');
    console.log('   🎯 Target: 286+ threat actors, thousands of victims\n');
    
    const results = await collector.collectAllVictimData();
    
    console.log('📊 Collection Results:');
    console.log(`   🎯 Victims Found: ${results.victims.length}`);
    console.log(`   👥 Threat Actors: ${results.threatActors.length}`);
    
    // Show top 5 groups
    if (results.statistics.top5Groups) {
      console.log('\n🏆 Top 5 Ransomware Groups by Victim Count:');
      results.statistics.top5Groups.forEach((group, index) => {
        console.log(`   ${index + 1}. ${group.group}: ${group.victims} victims`);
      });
    }
    
    // Show source breakdown
    console.log('\n📊 Source Breakdown:');
    for (const [source, stats] of Object.entries(results.statistics.sourceBreakdown)) {
      if (stats.error) {
        console.log(`   ❌ ${source}: Error - ${stats.error}`);
      } else {
        console.log(`   ✅ ${source}: ${stats.victims} victims, ${stats.threatActors} groups`);
      }
    }
    
    // Push to Supabase
    console.log('\n💾 Step 3: Pushing to Supabase database...');
    const supabase = new SupabaseClient();
    await supabase.initialize();
    
    // Insert threat actors
    console.log(`   📤 Inserting ${results.threatActors.length} threat actors...`);
    let insertedActors = 0;
    for (const actor of results.threatActors) {
      try {
        await supabase.insertThreatActor(actor);
        insertedActors++;
      } catch (error) {
        logger.warn(`Failed to insert threat actor ${actor.group_name}:`, error.message);
      }
    }
    
    // Insert victims  
    console.log(`   📤 Inserting ${results.victims.length} victims...`);
    let insertedVictims = 0;
    for (const victim of results.victims) {
      try {
        await supabase.insertVictim(victim);
        insertedVictims++;
      } catch (error) {
        logger.warn(`Failed to insert victim ${victim.company_name}:`, error.message);
      }
    }
    
    console.log('\n🎉 COMPREHENSIVE COLLECTION COMPLETE!');
    console.log(`   ✅ Threat Actors in Database: ${insertedActors}`);
    console.log(`   ✅ Victims in Database: ${insertedVictims}`);
    console.log(`   📊 Total Records: ${insertedActors + insertedVictims}`);
    
    // Final database status
    console.log('\n📊 Final Database Status:');
    const summary = await supabase.getDashboardSummary();
    console.log(`   🎯 Total Victims: ${summary.totalVictims}`);
    console.log(`   👥 Total Threat Actors: ${summary.totalThreatActors}`);
    console.log(`   📈 Total IOCs: ${summary.totalIOCs}`);
    console.log(`   🔍 Total Vulnerabilities: ${summary.totalVulnerabilities}`);
    
  } catch (error) {
    console.error('❌ Comprehensive collection failed:', error.message);
    console.error('Stack trace:', error.stack);
    process.exit(1);
  }
}

// Run if called directly
if (import.meta.url === `file://${process.argv[1]}`) {
  collectAllVictims();
}

export { collectAllVictims };