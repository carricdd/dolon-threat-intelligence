#!/usr/bin/env node

/**
 * QUICK Ransomware Collection - GET THE DATA NOW
 * Gets real threat actor data from ransomware.live - the source you wanted
 */

import { config } from 'dotenv';
import axios from 'axios';
import { SupabaseClient } from '../src/database/supabase-client.js';

config({ path: '.env.local' });

async function quickCollectRansomware() {
  console.log('🚀 QUICK RANSOMWARE COLLECTION - Getting real data NOW\n');
  
  try {
    // Get threat actors from ransomware.live
    console.log('📡 Fetching from ransomware.live (286+ groups)...');
    const response = await axios.get('https://api.ransomware.live/v1/groups', {
      timeout: 30000,
      headers: { 'User-Agent': 'Dolon-ThreatIntel/1.0' }
    });
    
    console.log(`✅ Retrieved ${response.data.length} ransomware groups\n`);
    
    // Parse the data simply
    const threatActors = [];
    let activeCount = 0;
    let seizedCount = 0;
    
    for (const group of response.data) {
      const activeLocations = group.locations?.filter(loc => loc.available) || [];
      const allLocations = group.locations || [];
      
      const isSeized = group.meta?.toLowerCase().includes('seized') || 
                      allLocations.some(loc => loc.title?.toLowerCase().includes('seized'));
      const isActive = activeLocations.length > 0 && !isSeized;
      
      if (isActive) activeCount++;
      if (isSeized) seizedCount++;
      
      const actor = {
        group_name: group.name,
        aliases: group.altname ? [group.altname] : [],
        status: isActive ? 'active' : (isSeized ? 'seized' : 'inactive'),
        description: group.description || null,
        extensions: group.extensions || [],
        btc_addresses: group.btc_address || [],
        leak_sites: allLocations.map(loc => loc.slug || loc.fqdn).filter(Boolean),
        active_sites: activeLocations.length,
        last_activity: activeLocations.length > 0 ? 
          activeLocations[0].lastscrape : 
          (allLocations.length > 0 ? allLocations[0].lastscrape : null),
        confidence_score: isActive ? 95 : (isSeized ? 85 : 70),
        source: 'ransomware.live',
        sophistication_level: group.description ? 'high' : 'medium',
        primary_motivation: 'financial',
        metadata: {
          captcha_protected: group.captcha || false,
          javascript_render: group.javascript_render || false,
          tools: group.tools || [],
          profile: group.profile || [],
          total_locations: allLocations.length,
          original_data: group
        }
      };
      
      threatActors.push(actor);
    }
    
    console.log('📊 Statistics:');
    console.log(`   🎯 Total Groups: ${threatActors.length}`);
    console.log(`   ✅ Active: ${activeCount}`);
    console.log(`   🚫 Seized: ${seizedCount}`);
    console.log(`   💤 Inactive: ${threatActors.length - activeCount - seizedCount}\n`);
    
    // Top 5 by active sites
    const topGroups = threatActors
      .filter(actor => actor.active_sites > 0)
      .sort((a, b) => b.active_sites - a.active_sites)
      .slice(0, 5);
    
    console.log('🏆 Top 5 Most Active Groups:');
    topGroups.forEach((group, index) => {
      console.log(`   ${index + 1}. ${group.group_name}: ${group.active_sites} active sites`);
    });
    
    // Push to Supabase
    console.log('\n💾 Pushing to Supabase database...');
    const supabase = new SupabaseClient();
    await supabase.initialize();
    
    let insertedCount = 0;
    for (const actor of threatActors) {
      try {
        await supabase.insertThreatActor(actor);
        insertedCount++;
      } catch (error) {
        // Skip duplicates silently
        if (!error.message.includes('duplicate') && !error.code === '23505') {
          console.warn(`Warning: Failed to insert ${actor.group_name}: ${error.message}`);
        }
      }
    }
    
    console.log(`✅ Successfully inserted/updated ${insertedCount} threat actors\n`);
    
    // Final status
    const summary = await supabase.getDashboardSummary();
    console.log('📊 Final Database Status:');
    console.log(`   👥 Total Threat Actors: ${summary.totalThreatActors}`);
    console.log(`   🎯 Total Victims: ${summary.totalVictims}`);
    console.log(`   📈 Total IOCs: ${summary.totalIOCs}`);
    console.log(`   🔍 Total Vulnerabilities: ${summary.totalVulnerabilities}`);
    
    console.log('\n🎉 QUICK COLLECTION COMPLETE - You now have REAL ransomware data!');
    
  } catch (error) {
    console.error('❌ Quick collection failed:', error.message);
    process.exit(1);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  quickCollectRansomware();
}

export { quickCollectRansomware };