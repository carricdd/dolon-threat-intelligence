#!/usr/bin/env node

/**
 * ADVANCED THREAT INTELLIGENCE ENGINE
 * 
 * Provides sophisticated analysis for customer threat advisory:
 * - Supply chain risk analysis (AbbVie → LifeScan style connections)
 * - Industry specialization and TTP patterns
 * - Threat actor relationship mapping
 * - Geographic targeting analysis
 * - Customer-specific threat landscape assessment
 */

import { config } from 'dotenv';
import { SupabaseClient } from '../src/database/supabase-client.js';
import fs from 'fs-extra';
import path from 'path';

config({ path: '.env.local' });

class AdvancedThreatIntelligenceEngine {
  constructor() {
    this.supabase = null;
    this.threatActors = [];
    this.industrySpecialists = new Map();
    this.geographicPatterns = new Map();
    this.ttpProfiles = new Map();
    this.supplyChainRisks = new Map();
    this.reportPath = 'output/advanced-threat-reports';
  }

  async initialize() {
    this.supabase = new SupabaseClient();
    await this.supabase.initialize();
    await fs.ensureDir(this.reportPath);
  }

  /**
   * Main analysis engine - generates comprehensive threat intelligence
   */
  async generateAdvancedThreatIntelligence(customerProfile = null) {
    console.log('🧠 ADVANCED THREAT INTELLIGENCE ENGINE STARTING...\n');
    console.log('🎯 Analysis Focus: Customer-driven threat advisory and relationship mapping\n');
    
    await this.initialize();
    
    // Load all threat data
    await this.loadThreatIntelligence();
    
    // Core analyses
    await this.analyzeIndustrySpecialization();
    await this.analyzeGeographicPatterns();
    await this.analyzeTTPProfiles();
    await this.analyzeSupplyChainRisks();
    
    // Customer-specific analysis if provided
    if (customerProfile) {
      await this.generateCustomerThreatAssessment(customerProfile);
    }
    
    // Generate comprehensive reports
    await this.generateThreatHuntingGuidance();
    await this.generateIndustryThreatReports();
    await this.generateSupplyChainRiskReport();
    
    console.log('\n✅ ADVANCED THREAT INTELLIGENCE ANALYSIS COMPLETE!');
  }

  /**
   * Load comprehensive threat intelligence data
   */
  async loadThreatIntelligence() {
    console.log('📊 Loading comprehensive threat intelligence...');
    
    const { data: actors, error } = await this.supabase.client
      .from('threat_actors')
      .select('*')
      .order('group_name');
    
    if (error) throw error;
    
    this.threatActors = actors;
    console.log(`✅ Loaded ${actors.length} threat actors with full intelligence profiles\n`);
  }

  /**
   * Analyze industry specialization patterns
   */
  async analyzeIndustrySpecialization() {
    console.log('🏭 INDUSTRY SPECIALIZATION ANALYSIS');
    console.log('====================================');
    
    const industryTargeting = new Map();
    const specialistGroups = new Map();
    
    for (const actor of this.threatActors) {
      const victimCount = actor.metadata?.victim_count || 0;
      if (victimCount === 0) continue;
      
      // Extract industry targeting from metadata
      const industries = actor.target_industries || [];
      const industryBreakdown = actor.metadata?.industry_breakdown || {};
      
      for (const industryStr of industries) {
        try {
          const industry = typeof industryStr === 'string' ? JSON.parse(industryStr) : industryStr;
          if (industry.name && industry.count) {
            
            // Global industry targeting
            if (!industryTargeting.has(industry.name)) {
              industryTargeting.set(industry.name, {
                totalVictims: 0,
                groups: new Set(),
                averageVictimCount: 0,
                specialists: []
              });
            }
            
            const industryData = industryTargeting.get(industry.name);
            industryData.totalVictims += industry.count;
            industryData.groups.add(actor.group_name);
            
            // Identify specialists (>70% of victims in one industry)
            const specialization = industry.count / victimCount;
            if (specialization >= 0.7 && industry.count >= 10) {
              industryData.specialists.push({
                group: actor.group_name,
                specialization: Math.round(specialization * 100),
                victimCount: industry.count,
                totalVictims: victimCount,
                sophistication: actor.sophistication_level,
                status: actor.status
              });
              
              specialistGroups.set(actor.group_name, {
                primaryIndustry: industry.name,
                specialization: specialization,
                ...actor
              });
            }
          }
        } catch (e) {
          // Skip malformed entries
        }
      }
    }
    
    // Calculate averages and sort
    for (const [industry, data] of industryTargeting) {
      data.averageVictimCount = Math.round(data.totalVictims / data.groups.size);
      data.specialists.sort((a, b) => b.victimCount - a.victimCount);
    }
    
    this.industrySpecialists = specialistGroups;
    
    // Display results
    console.log('🎯 Industry Targeting Patterns:');
    const sortedIndustries = Array.from(industryTargeting.entries())
      .sort(([,a], [,b]) => b.totalVictims - a.totalVictims)
      .slice(0, 10);
    
    for (const [industry, data] of sortedIndustries) {
      console.log(`   ${industry.padEnd(30)}: ${data.totalVictims} victims, ${data.groups.size} groups, ${data.specialists.length} specialists`);
    }
    
    console.log('\n🎯 Industry Specialists (>70% focus):');
    const topSpecialists = Array.from(specialistGroups.values())
      .sort((a, b) => (b.metadata?.victim_count || 0) - (a.metadata?.victim_count || 0))
      .slice(0, 15);
    
    for (const specialist of topSpecialists) {
      const specialization = Math.round(specialist.specialization * 100);
      console.log(`   ${specialist.group_name.padEnd(20)}: ${specialization}% focus on ${specialist.primaryIndustry} (${specialist.metadata?.victim_count || 0} victims)`);
    }
    
    console.log('');
  }

  /**
   * Analyze geographic patterns and regional focus
   */
  async analyzeGeographicPatterns() {
    console.log('🌍 GEOGRAPHIC TARGETING ANALYSIS');
    console.log('=================================');
    
    const countryTargeting = new Map();
    const regionalSpecialists = new Map();
    
    for (const actor of this.threatActors) {
      const victimCount = actor.metadata?.victim_count || 0;
      if (victimCount === 0) continue;
      
      const countries = actor.target_countries || [];
      
      for (const countryStr of countries) {
        try {
          const country = typeof countryStr === 'string' ? JSON.parse(countryStr) : countryStr;
          if (country.name && country.count) {
            
            if (!countryTargeting.has(country.name)) {
              countryTargeting.set(country.name, {
                totalVictims: 0,
                groups: new Set(),
                specialists: []
              });
            }
            
            const countryData = countryTargeting.get(country.name);
            countryData.totalVictims += country.count;
            countryData.groups.add(actor.group_name);
            
            // Regional specialists
            const focus = country.count / victimCount;
            if (focus >= 0.6 && country.count >= 5) {
              countryData.specialists.push({
                group: actor.group_name,
                focus: Math.round(focus * 100),
                victimCount: country.count
              });
            }
          }
        } catch (e) {
          // Skip malformed entries
        }
      }
    }
    
    this.geographicPatterns = countryTargeting;
    
    console.log('🌐 Geographic Targeting:');
    const sortedCountries = Array.from(countryTargeting.entries())
      .sort(([,a], [,b]) => b.totalVictims - a.totalVictims)
      .slice(0, 15);
    
    for (const [country, data] of sortedCountries) {
      console.log(`   ${country.padEnd(12)}: ${data.totalVictims} victims, ${data.groups.size} groups${data.specialists.length > 0 ? `, ${data.specialists.length} focused` : ''}`);
    }
    
    console.log('');
  }

  /**
   * Analyze TTP profiles and attack patterns
   */
  async analyzeTTPProfiles() {
    console.log('⚔️  TTP PATTERN ANALYSIS');
    console.log('========================');
    
    const ttpPatterns = new Map();
    const sophisticationProfiles = {
      high: { count: 0, avgVictims: 0, patterns: new Set() },
      medium: { count: 0, avgVictims: 0, patterns: new Set() },
      low: { count: 0, avgVictims: 0, patterns: new Set() }
    };
    
    for (const actor of this.threatActors) {
      const victimCount = actor.metadata?.victim_count || 0;
      const sophistication = actor.sophistication_level || 'unknown';
      const ttps = actor.signature_ttps || {};
      
      // Sophistication analysis
      if (sophisticationProfiles[sophistication]) {
        sophisticationProfiles[sophistication].count++;
        sophisticationProfiles[sophistication].avgVictims += victimCount;
      }
      
      // TTP pattern extraction
      if (actor.metadata?.original_data) {
        const metadata = actor.metadata.original_data;
        
        // Extract tools and techniques
        if (metadata.tools) {
          for (const tool of metadata.tools) {
            if (!ttpPatterns.has(tool)) {
              ttpPatterns.set(tool, { groups: new Set(), totalVictims: 0 });
            }
            ttpPatterns.get(tool).groups.add(actor.group_name);
            ttpPatterns.get(tool).totalVictims += victimCount;
          }
        }
        
        // Extract extensions (ransomware signatures)
        if (metadata.extensions) {
          for (const ext of metadata.extensions) {
            const pattern = `File Extension: ${ext}`;
            if (!ttpPatterns.has(pattern)) {
              ttpPatterns.set(pattern, { groups: new Set(), totalVictims: 0 });
            }
            ttpPatterns.get(pattern).groups.add(actor.group_name);
            ttpPatterns.get(pattern).totalVictims += victimCount;
          }
        }
      }
    }
    
    // Calculate sophistication averages
    for (const [level, data] of Object.entries(sophisticationProfiles)) {
      if (data.count > 0) {
        data.avgVictims = Math.round(data.avgVictims / data.count);
      }
    }
    
    this.ttpProfiles = ttpPatterns;
    
    console.log('🎯 Sophistication vs Impact:');
    for (const [level, data] of Object.entries(sophisticationProfiles)) {
      console.log(`   ${level.toUpperCase().padEnd(8)}: ${data.count} groups, avg ${data.avgVictims} victims per group`);
    }
    
    console.log('\n⚔️  Common TTPs:');
    const sortedTTPs = Array.from(ttpPatterns.entries())
      .sort(([,a], [,b]) => b.groups.size - a.groups.size)
      .slice(0, 10);
    
    for (const [ttp, data] of sortedTTPs) {
      console.log(`   ${ttp.padEnd(30)}: ${data.groups.size} groups, ${data.totalVictims} total victims`);
    }
    
    console.log('');
  }

  /**
   * Analyze supply chain risks (AbbVie → LifeScan style analysis)
   */
  async analyzeSupplyChainRisks() {
    console.log('🔗 SUPPLY CHAIN RISK ANALYSIS');
    console.log('==============================');
    
    // Industry clustering for supply chain risk
    const industryGroups = new Map();
    const crossIndustryActors = [];
    
    for (const actor of this.threatActors) {
      const victimCount = actor.metadata?.victim_count || 0;
      if (victimCount === 0) continue;
      
      const industries = actor.target_industries || [];
      const actorIndustries = [];
      
      for (const industryStr of industries) {
        try {
          const industry = typeof industryStr === 'string' ? JSON.parse(industryStr) : industryStr;
          if (industry.name && industry.count > 0) {
            actorIndustries.push(industry.name);
            
            if (!industryGroups.has(industry.name)) {
              industryGroups.set(industry.name, new Set());
            }
            industryGroups.get(industry.name).add(actor.group_name);
          }
        } catch (e) {
          // Skip malformed
        }
      }
      
      // Cross-industry actors (supply chain risks)
      if (actorIndustries.length > 2) {
        crossIndustryActors.push({
          group: actor.group_name,
          industries: actorIndustries,
          victimCount: victimCount,
          sophistication: actor.sophistication_level,
          status: actor.status
        });
      }
    }
    
    console.log('🏭 Industry Clusters (shared threat actors):');
    const relatedIndustries = [];
    const industryList = Array.from(industryGroups.keys());
    
    for (let i = 0; i < industryList.length; i++) {
      for (let j = i + 1; j < industryList.length; j++) {
        const industry1 = industryList[i];
        const industry2 = industryList[j];
        const actors1 = industryGroups.get(industry1);
        const actors2 = industryGroups.get(industry2);
        
        const sharedActors = new Set([...actors1].filter(x => actors2.has(x)));
        if (sharedActors.size >= 3) {
          relatedIndustries.push({
            industries: [industry1, industry2],
            sharedActors: sharedActors.size,
            actors: Array.from(sharedActors)
          });
        }
      }
    }
    
    relatedIndustries.sort((a, b) => b.sharedActors - a.sharedActors);
    
    for (const relation of relatedIndustries.slice(0, 10)) {
      console.log(`   ${relation.industries[0]} ↔ ${relation.industries[1]}: ${relation.sharedActors} shared threat actors`);
      console.log(`     Common threats: ${relation.actors.slice(0, 5).join(', ')}`);
    }
    
    console.log('\n🌐 Cross-Industry Threat Actors (Supply Chain Risk):');
    crossIndustryActors
      .sort((a, b) => b.victimCount - a.victimCount)
      .slice(0, 10)
      .forEach(actor => {
        console.log(`   ${actor.group.padEnd(15)}: ${actor.industries.length} industries, ${actor.victimCount} victims`);
        console.log(`     Targets: ${actor.industries.slice(0, 3).join(', ')}`);
      });
    
    this.supplyChainRisks = new Map(relatedIndustries.map(r => [r.industries.join('↔'), r]));
    console.log('');
  }

  /**
   * Generate customer-specific threat assessment
   */
  async generateCustomerThreatAssessment(customerProfile) {
    console.log(`🎯 CUSTOMER THREAT ASSESSMENT: ${customerProfile.name.toUpperCase()}`);
    console.log('================================================');
    
    const {
      name,
      industry,
      subIndustry,
      geography,
      companySize,
      partners = [],
      suppliers = []
    } = customerProfile;
    
    // Direct industry threats
    const directThreats = this.threatActors.filter(actor => {
      const industries = actor.target_industries || [];
      return industries.some(industryStr => {
        try {
          const ind = typeof industryStr === 'string' ? JSON.parse(industryStr) : industryStr;
          return ind.name === industry || ind.name === subIndustry;
        } catch (e) { return false; }
      });
    });
    
    // Geographic threats
    const geoThreats = this.threatActors.filter(actor => {
      const countries = actor.target_countries || [];
      return countries.some(countryStr => {
        try {
          const country = typeof countryStr === 'string' ? JSON.parse(countryStr) : countryStr;
          return country.name === geography;
        } catch (e) { return false; }
      });
    });
    
    // Supply chain threats
    const supplyChainThreats = [];
    for (const partner of [...partners, ...suppliers]) {
      const partnerThreats = this.threatActors.filter(actor => {
        const industries = actor.target_industries || [];
        return industries.some(industryStr => {
          try {
            const ind = typeof industryStr === 'string' ? JSON.parse(industryStr) : industryStr;
            return ind.name === partner.industry;
          } catch (e) { return false; }
        });
      });
      
      supplyChainThreats.push({
        partner: partner.name,
        industry: partner.industry,
        threats: partnerThreats.slice(0, 5)
      });
    }
    
    console.log(`🏭 Direct Industry Threats (${industry}):`);
    directThreats
      .sort((a, b) => (b.metadata?.victim_count || 0) - (a.metadata?.victim_count || 0))
      .slice(0, 10)
      .forEach(actor => {
        const victimCount = actor.metadata?.victim_count || 0;
        console.log(`   ${actor.group_name.padEnd(20)}: ${victimCount} victims, ${actor.status} status`);
      });
    
    console.log(`\n🌍 Geographic Threats (${geography}):`);
    geoThreats
      .sort((a, b) => (b.metadata?.victim_count || 0) - (a.metadata?.victim_count || 0))
      .slice(0, 10)
      .forEach(actor => {
        const victimCount = actor.metadata?.victim_count || 0;
        console.log(`   ${actor.group_name.padEnd(20)}: ${victimCount} victims, ${actor.status} status`);
      });
    
    console.log('\n🔗 Supply Chain Risk Assessment:');
    for (const sc of supplyChainThreats.slice(0, 5)) {
      console.log(`   ${sc.partner} (${sc.industry}): ${sc.threats.length} relevant threats`);
      sc.threats.slice(0, 3).forEach(threat => {
        console.log(`     - ${threat.group_name} (${threat.metadata?.victim_count || 0} victims)`);
      });
    }
    
    // Generate threat hunting priorities
    const allRelevantThreats = [...new Set([
      ...directThreats,
      ...geoThreats,
      ...supplyChainThreats.flatMap(sc => sc.threats)
    ])];
    
    console.log('\n🎯 TOP THREAT HUNTING PRIORITIES:');
    allRelevantThreats
      .sort((a, b) => {
        const scoreA = (a.metadata?.victim_count || 0) * (a.confidence_score || 50);
        const scoreB = (b.metadata?.victim_count || 0) * (b.confidence_score || 50);
        return scoreB - scoreA;
      })
      .slice(0, 15)
      .forEach((actor, i) => {
        const victimCount = actor.metadata?.victim_count || 0;
        const score = victimCount * (actor.confidence_score || 50);
        console.log(`   ${String(i + 1).padStart(2)}. ${actor.group_name.padEnd(15)}: Priority ${Math.round(score/1000)} (${victimCount} victims, ${actor.confidence_score}% confidence)`);
      });
    
    console.log('');
    
    return {
      directThreats: directThreats.length,
      geoThreats: geoThreats.length,
      supplyChainRisks: supplyChainThreats.length,
      topPriorities: allRelevantThreats.slice(0, 15)
    };
  }

  /**
   * Generate comprehensive reports
   */
  async generateThreatHuntingGuidance() {
    const reportData = {
      timestamp: new Date().toISOString(),
      industrySpecialists: Array.from(this.industrySpecialists.values()),
      geographicPatterns: Object.fromEntries(this.geographicPatterns),
      ttpProfiles: Object.fromEntries(this.ttpProfiles),
      supplyChainRisks: Object.fromEntries(this.supplyChainRisks)
    };
    
    const reportPath = path.join(this.reportPath, `threat-hunting-guidance-${new Date().toISOString().split('T')[0]}.json`);
    await fs.writeJSON(reportPath, reportData, { spaces: 2 });
    
    console.log(`📊 Threat hunting guidance report saved: ${reportPath}`);
  }

  async generateIndustryThreatReports() {
    const industries = ['Healthcare', 'Manufacturing', 'Technology', 'Financial', 'Business Services'];
    
    for (const industry of industries) {
      const industryThreats = this.threatActors.filter(actor => {
        const industries = actor.target_industries || [];
        return industries.some(industryStr => {
          try {
            const ind = typeof industryStr === 'string' ? JSON.parse(industryStr) : industryStr;
            return ind.name === industry;
          } catch (e) { return false; }
        });
      });
      
      const reportData = {
        industry,
        threatCount: industryThreats.length,
        topThreats: industryThreats
          .sort((a, b) => (b.metadata?.victim_count || 0) - (a.metadata?.victim_count || 0))
          .slice(0, 20)
          .map(actor => ({
            name: actor.group_name,
            victims: actor.metadata?.victim_count || 0,
            status: actor.status,
            sophistication: actor.sophistication_level,
            lastActivity: actor.last_activity
          }))
      };
      
      const reportPath = path.join(this.reportPath, `industry-threat-report-${industry.toLowerCase()}.json`);
      await fs.writeJSON(reportPath, reportData, { spaces: 2 });
    }
    
    console.log('📊 Industry-specific threat reports generated');
  }

  async generateSupplyChainRiskReport() {
    const supplyChainData = {
      timestamp: new Date().toISOString(),
      riskRelationships: Object.fromEntries(this.supplyChainRisks),
      crossIndustryActors: this.threatActors
        .filter(actor => {
          const industries = actor.target_industries || [];
          return industries.length > 2;
        })
        .map(actor => ({
          name: actor.group_name,
          industries: actor.target_industries,
          victims: actor.metadata?.victim_count || 0,
          sophistication: actor.sophistication_level
        }))
    };
    
    const reportPath = path.join(this.reportPath, 'supply-chain-risk-analysis.json');
    await fs.writeJSON(reportPath, supplyChainData, { spaces: 2 });
    
    console.log(`📊 Supply chain risk report saved: ${reportPath}`);
  }
}

// Example usage for customer assessment
async function runLifeScanExample() {
  const engine = new AdvancedThreatIntelligenceEngine();
  
  // LifeScan customer profile (medical device company)
  const lifeScanProfile = {
    name: 'LifeScan',
    industry: 'Healthcare',
    subIndustry: 'Medical Devices',
    geography: 'US',
    companySize: 'large',
    partners: [
      { name: 'AbbVie', industry: 'Healthcare' },
      { name: 'Johnson & Johnson', industry: 'Healthcare' }
    ],
    suppliers: [
      { name: 'Various', industry: 'Manufacturing' },
      { name: 'Tech Vendors', industry: 'Technology' }
    ]
  };
  
  await engine.generateAdvancedThreatIntelligence(lifeScanProfile);
}

async function main() {
  const engine = new AdvancedThreatIntelligenceEngine();
  await engine.generateAdvancedThreatIntelligence();
}

if (import.meta.url === `file://${process.argv[1]}`) {
  if (process.argv.includes('--lifescan-example')) {
    runLifeScanExample();
  } else {
    main();
  }
}

export { AdvancedThreatIntelligenceEngine };