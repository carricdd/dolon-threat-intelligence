import axios from 'axios';
import fs from 'fs-extra';
import path from 'path';
import { logger } from '../utils/logger.js';

export class VictimTracker {
  constructor(config) {
    this.config = config;
    this.victims = new Map();
    this.threatActors = new Map();
    this.industryMapping = new Map();
  }

  async initialize() {
    await fs.ensureDir('data/victims');
    await fs.ensureDir('data/threat-actors');
    await this.loadVictimDatabase();
    await this.loadThreatActorProfiles();
    await this.loadIndustryMappings();
    logger.info('Victim tracker initialized');
  }

  async loadVictimDatabase() {
    try {
      const victimsPath = 'data/victims/victims.json';
      if (await fs.pathExists(victimsPath)) {
        const victims = await fs.readJson(victimsPath);
        this.victims = new Map(Object.entries(victims));
      }
    } catch (error) {
      logger.warn('Could not load victim database:', error);
    }
  }

  async loadThreatActorProfiles() {
    try {
      const actorsPath = 'data/threat-actors/actors.json';
      if (await fs.pathExists(actorsPath)) {
        const actors = await fs.readJson(actorsPath);
        this.threatActors = new Map(Object.entries(actors));
      }
    } catch (error) {
      logger.warn('Could not load threat actor profiles:', error);
    }
  }

  async loadIndustryMappings() {
    const naicsMappings = {
      '11': 'Agriculture, Forestry, Fishing and Hunting',
      '21': 'Mining, Quarrying, and Oil and Gas Extraction',
      '22': 'Utilities',
      '23': 'Construction',
      '31-33': 'Manufacturing',
      '42': 'Wholesale Trade',
      '44-45': 'Retail Trade',
      '48-49': 'Transportation and Warehousing',
      '51': 'Information',
      '52': 'Finance and Insurance',
      '53': 'Real Estate and Rental and Leasing',
      '54': 'Professional, Scientific, and Technical Services',
      '55': 'Management of Companies and Enterprises',
      '56': 'Administrative and Support and Waste Management',
      '61': 'Educational Services',
      '62': 'Health Care and Social Assistance',
      '71': 'Arts, Entertainment, and Recreation',
      '72': 'Accommodation and Food Services',
      '81': 'Other Services',
      '92': 'Public Administration'
    };
    
    this.industryMapping = new Map(Object.entries(naicsMappings));
  }

  async trackRansomwareVictims() {
    logger.info('Tracking ransomware victims from active sources');
    
    try {
      // Track from ransomware.live (recent victims and cyberattacks)
      await this.trackFromRansomwareLive();
      
      // Track healthcare-specific victims
      await this.trackHealthcareSectorVictims();
      
      // Track from RansomLook
      await this.trackFromRansomLook();
      
      // Track from government breach databases
      await this.trackFromGovernmentSources();
      
      // Track from state AG notifications
      await this.trackFromStateAGSources();
      
      await this.saveVictimDatabase();
      logger.info(`Victim tracking completed. Total victims: ${this.victims.size}`);
      
    } catch (error) {
      logger.error('Error during victim tracking:', error);
    }
  }

  async trackFromRansomwareLive() {
    try {
      // Get recent victims
      const recentResponse = await axios.get('https://api.ransomware.live/v2/recentvictims', { 
        timeout: 10000,
        headers: { 'User-Agent': 'Dolon-ThreatIntel/1.0' }
      });
      
      const recentVictims = recentResponse.data;
      logger.info(`Fetched ${recentVictims.length} recent victims from ransomware.live`);
      
      for (const victim of recentVictims) {
        if (victim.victim && victim.group) {
          const victimId = this.generateVictimId(victim.victim, victim.group);
          
          const victimData = {
            id: victimId,
            companyName: victim.victim,
            threatGroup: victim.group,
            discoveredDate: victim.discovered || new Date().toISOString(),
            publishedDate: victim.attackdate || victim.discovered,
            leakSiteURL: victim.claim_url,
            description: victim.description || '',
            source: 'ransomware.live',
            status: 'active',
            industry: this.detectIndustry(victim.victim, victim.description || ''),
            location: this.detectLocation(victim.victim, victim.description || ''),
            estimatedSize: this.estimateCompanySize(victim.victim),
            website: victim.domain || null,
            country: victim.country || null,
            activity: victim.activity || null,
            screenshot: victim.screenshot || null,
            infostealer: victim.infostealer || null
          };
          
          this.addOrUpdateVictim(victimId, victimData);
          this.updateThreatActorProfile(victim.group, victimData);
        }
      }

      // Also get recent cyberattacks for additional context
      await this.trackRecentCyberattacks();
      
    } catch (error) {
      logger.warn('Failed to track from ransomware.live:', error.message);
    }
  }

  async trackRecentCyberattacks() {
    try {
      const cyberResponse = await axios.get('https://api.ransomware.live/v2/recentcyberattacks', {
        timeout: 10000,
        headers: { 'User-Agent': 'Dolon-ThreatIntel/1.0' }
      });

      const attacks = cyberResponse.data;
      logger.info(`Fetched ${attacks.length} recent cyberattacks from ransomware.live`);

      for (const attack of attacks) {
        if (attack.victim && attack.group) {
          const victimId = this.generateVictimId(attack.victim, attack.group);
          
          // Check if this is new information not already captured
          if (!this.victims.has(victimId)) {
            const victimData = {
              id: victimId,
              companyName: attack.victim,
              threatGroup: attack.group,
              discoveredDate: attack.discovered || new Date().toISOString(),
              publishedDate: attack.attackdate || attack.discovered,
              leakSiteURL: attack.claim_url,
              description: attack.description || '',
              source: 'ransomware.live-cyberattacks',
              status: 'active',
              industry: this.detectIndustry(attack.victim, attack.description || ''),
              location: this.detectLocation(attack.victim, attack.description || ''),
              estimatedSize: this.estimateCompanySize(attack.victim),
              website: attack.domain || null,
              country: attack.country || null,
              activity: attack.activity || null
            };
            
            this.addOrUpdateVictim(victimId, victimData);
            this.updateThreatActorProfile(attack.group, victimData);
          }
        }
      }
    } catch (error) {
      logger.warn('Failed to track recent cyberattacks:', error.message);
    }
  }

  async trackHealthcareSectorVictims() {
    try {
      // Get victims specifically in healthcare sector
      const healthcareResponse = await axios.get('https://api.ransomware.live/v2/sectorvictims/healthcare', {
        timeout: 10000,
        headers: { 'User-Agent': 'Dolon-ThreatIntel/1.0' }
      });

      const healthcareVictims = healthcareResponse.data;
      logger.info(`Fetched ${healthcareVictims.length} healthcare sector victims`);

      for (const victim of healthcareVictims) {
        if (victim.victim && victim.group) {
          const victimId = this.generateVictimId(victim.victim, victim.group);
          
          const victimData = {
            id: victimId,
            companyName: victim.victim,
            threatGroup: victim.group,
            discoveredDate: victim.discovered || new Date().toISOString(),
            publishedDate: victim.attackdate || victim.discovered,
            leakSiteURL: victim.claim_url,
            description: victim.description || '',
            source: 'ransomware.live-healthcare',
            status: 'active',
            industry: 'healthcare', // Confirmed healthcare sector
            location: this.detectLocation(victim.victim, victim.description || ''),
            estimatedSize: this.estimateCompanySize(victim.victim),
            website: victim.domain || null,
            country: victim.country || null,
            activity: victim.activity || null,
            sector: 'healthcare'
          };
          
          this.addOrUpdateVictim(victimId, victimData);
          this.updateThreatActorProfile(victim.group, victimData);
        }
      }
    } catch (error) {
      logger.warn('Failed to track healthcare sector victims:', error.message);
    }
  }

  async trackFromRansomLook() {
    try {
      // RansomLook may require different API endpoint - placeholder for implementation
      logger.info('RansomLook tracking - API endpoint to be configured');
    } catch (error) {
      logger.warn('Failed to track from RansomLook:', error.message);
    }
  }

  async trackFromGovernmentSources() {
    // Track from HHS Healthcare breaches
    await this.trackFromHHSBreaches();
    
    // Track from Privacy Rights Clearinghouse
    await this.trackFromPRCDatabase();
  }

  async trackFromHHSBreaches() {
    try {
      // HHS provides CSV data - this would need to be implemented based on their data format
      logger.info('HHS breach tracking - CSV parser to be implemented');
    } catch (error) {
      logger.warn('Failed to track from HHS:', error.message);
    }
  }

  async trackFromPRCDatabase() {
    try {
      // Privacy Rights Clearinghouse tracking
      logger.info('PRC database tracking - web scraper to be implemented');
    } catch (error) {
      logger.warn('Failed to track from PRC:', error.message);
    }
  }

  async trackFromStateAGSources() {
    const stateAGSources = [
      { state: 'CA', url: 'https://oag.ca.gov/privacy/databreach/list' },
      { state: 'NY', url: 'https://ag.ny.gov/bureau/internet-privacy-bureau' },
      { state: 'MA', url: 'https://www.mass.gov/lists/data-breach-notifications' },
      { state: 'TX', url: 'https://www.texasattorneygeneral.gov/consumer-protection/identity-theft/data-breach-notifications' }
    ];

    for (const source of stateAGSources) {
      try {
        // Each state has different formats - would need custom scrapers
        logger.info(`Tracking from ${source.state} AG notifications - scraper to be implemented`);
      } catch (error) {
        logger.warn(`Failed to track from ${source.state} AG:`, error.message);
      }
    }
  }

  generateVictimId(companyName, threatGroup) {
    const cleanName = companyName.toLowerCase().replace(/[^a-z0-9]/g, '');
    const cleanGroup = threatGroup.toLowerCase().replace(/[^a-z0-9]/g, '');
    return `${cleanName}-${cleanGroup}-${Date.now()}`;
  }

  addOrUpdateVictim(victimId, victimData) {
    const existing = this.victims.get(victimId);
    
    if (existing) {
      // Update with new information
      const updated = { ...existing, ...victimData, lastUpdated: new Date().toISOString() };
      this.victims.set(victimId, updated);
      logger.debug(`Updated victim: ${victimData.companyName}`);
    } else {
      // Add new victim
      victimData.firstSeen = new Date().toISOString();
      this.victims.set(victimId, victimData);
      logger.info(`New victim tracked: ${victimData.companyName} (${victimData.threatGroup})`);
    }
  }

  updateThreatActorProfile(groupName, victimData) {
    const existing = this.threatActors.get(groupName);
    
    const profile = existing || {
      name: groupName,
      aliases: [],
      firstSeen: new Date().toISOString(),
      lastActivity: new Date().toISOString(),
      victims: [],
      targetIndustries: [],
      targetCountries: [],
      ttps: [],
      infrastructure: {
        leakSites: [],
        paymentMethods: [],
        contactMethods: []
      },
      timeline: []
    };

    // Update profile with victim information
    profile.lastActivity = new Date().toISOString();
    profile.victims.push({
      companyName: victimData.companyName,
      discoveredDate: victimData.discoveredDate,
      industry: victimData.industry,
      location: victimData.location
    });

    // Update targeting patterns
    if (victimData.industry && !profile.targetIndustries.includes(victimData.industry)) {
      profile.targetIndustries.push(victimData.industry);
    }
    
    if (victimData.location && !profile.targetCountries.includes(victimData.location)) {
      profile.targetCountries.push(victimData.location);
    }

    // Update infrastructure
    if (victimData.leakSiteURL && !profile.infrastructure.leakSites.includes(victimData.leakSiteURL)) {
      profile.infrastructure.leakSites.push(victimData.leakSiteURL);
    }

    // Add timeline entry
    profile.timeline.push({
      date: victimData.discoveredDate,
      event: 'victim_posted',
      victim: victimData.companyName,
      source: victimData.source
    });

    this.threatActors.set(groupName, profile);
  }

  detectIndustry(companyName, description = '') {
    const text = `${companyName} ${description}`.toLowerCase();
    
    const industryKeywords = {
      'healthcare': [
        'hospital', 'medical', 'healthcare', 'clinic', 'pharma', 'dental', 'health',
        'surgery', 'surgical', 'care', 'physician', 'doctor', 'nurses', 'nursing',
        'emergency', 'ambulance', 'rehab', 'rehabilitation', 'therapy', 'therapeutic',
        'radiology', 'laboratory', 'diagnostic', 'oncology', 'cardiology', 'pediatric',
        'mental health', 'behavioral', 'wellness', 'medicare', 'medicaid', 'patient',
        'outpatient', 'inpatient', 'urgent care', 'family practice', 'specialist',
        'biotech', 'pharmaceutical', 'medical device', 'ehr', 'emr', 'hipaa'
      ],
      'financial': ['bank', 'credit', 'finance', 'insurance', 'investment', 'mortgage', 'loan', 'securities', 'fund', 'wealth'],
      'education': ['school', 'university', 'college', 'education', 'academy', 'institute', 'learning', 'student', 'campus'],
      'government': ['city', 'county', 'state', 'government', 'municipal', 'federal', 'public', 'agency', 'department'],
      'manufacturing': ['manufacturing', 'factory', 'industrial', 'production', 'assembly', 'automotive', 'aerospace'],
      'technology': ['software', 'tech', 'IT', 'computer', 'digital', 'data', 'cloud', 'cyber', 'systems'],
      'retail': ['retail', 'store', 'shop', 'commerce', 'mall', 'grocery', 'supermarket', 'restaurant', 'hospitality'],
      'legal': ['law', 'legal', 'attorney', 'firm', 'court', 'justice', 'counsel', 'litigation'],
      'construction': ['construction', 'building', 'contractor', 'engineering', 'architecture', 'real estate'],
      'energy': ['energy', 'power', 'electric', 'utility', 'oil', 'gas', 'renewable', 'nuclear', 'solar']
    };

    for (const [industry, keywords] of Object.entries(industryKeywords)) {
      if (keywords.some(keyword => text.includes(keyword))) {
        return industry;
      }
    }
    
    return 'unknown';
  }

  detectLocation(companyName, description = '') {
    const text = `${companyName} ${description}`.toLowerCase();
    
    // Simple country detection - can be enhanced
    const locationKeywords = {
      'USA': ['usa', 'us', 'america', 'united states'],
      'Canada': ['canada', 'canadian'],
      'UK': ['uk', 'britain', 'england', 'scotland', 'wales'],
      'Germany': ['germany', 'german', 'deutschland'],
      'France': ['france', 'french'],
      'Australia': ['australia', 'australian'],
      'Japan': ['japan', 'japanese']
    };

    for (const [country, keywords] of Object.entries(locationKeywords)) {
      if (keywords.some(keyword => text.includes(keyword))) {
        return country;
      }
    }
    
    return 'unknown';
  }

  estimateCompanySize(companyName) {
    const name = companyName.toLowerCase();
    
    if (name.includes('international') || name.includes('global') || name.includes('worldwide')) {
      return 'large';
    }
    
    if (name.includes('inc') || name.includes('corp') || name.includes('ltd')) {
      return 'medium';
    }
    
    return 'unknown';
  }

  async saveVictimDatabase() {
    try {
      const victimsPath = 'data/victims/victims.json';
      const victimsObj = Object.fromEntries(this.victims);
      await fs.writeJson(victimsPath, victimsObj, { spaces: 2 });
      
      const actorsPath = 'data/threat-actors/actors.json';
      const actorsObj = Object.fromEntries(this.threatActors);
      await fs.writeJson(actorsPath, actorsObj, { spaces: 2 });
      
      logger.info('Victim database saved successfully');
    } catch (error) {
      logger.error('Error saving victim database:', error);
    }
  }

  async generateVictimReport(filters = {}) {
    const victims = Array.from(this.victims.values());
    
    let filteredVictims = victims;
    
    if (filters.industry) {
      filteredVictims = filteredVictims.filter(v => v.industry === filters.industry);
    }
    
    if (filters.threatGroup) {
      filteredVictims = filteredVictims.filter(v => v.threatGroup === filters.threatGroup);
    }
    
    if (filters.dateRange) {
      const { start, end } = filters.dateRange;
      filteredVictims = filteredVictims.filter(v => {
        const victimDate = new Date(v.discoveredDate);
        return victimDate >= start && victimDate <= end;
      });
    }

    return {
      totalVictims: filteredVictims.length,
      victims: filteredVictims,
      industryBreakdown: this.analyzeByIndustry(filteredVictims),
      threatGroupBreakdown: this.analyzeByThreatGroup(filteredVictims),
      timelineAnalysis: this.analyzeTimeline(filteredVictims)
    };
  }

  analyzeByIndustry(victims) {
    const breakdown = {};
    victims.forEach(victim => {
      const industry = victim.industry || 'unknown';
      breakdown[industry] = (breakdown[industry] || 0) + 1;
    });
    return breakdown;
  }

  analyzeByThreatGroup(victims) {
    const breakdown = {};
    victims.forEach(victim => {
      const group = victim.threatGroup || 'unknown';
      breakdown[group] = (breakdown[group] || 0) + 1;
    });
    return breakdown;
  }

  analyzeTimeline(victims) {
    const timeline = {};
    victims.forEach(victim => {
      const date = victim.discoveredDate ? victim.discoveredDate.split('T')[0] : 'unknown';
      timeline[date] = (timeline[date] || 0) + 1;
    });
    return timeline;
  }

  async getThreatActorProfile(groupName) {
    return this.threatActors.get(groupName);
  }

  async searchVictims(query) {
    const results = [];
    const searchTerm = query.toLowerCase();
    
    for (const victim of this.victims.values()) {
      if (victim.companyName.toLowerCase().includes(searchTerm) ||
          victim.threatGroup.toLowerCase().includes(searchTerm) ||
          victim.industry.toLowerCase().includes(searchTerm)) {
        results.push(victim);
      }
    }
    
    return results;
  }
}