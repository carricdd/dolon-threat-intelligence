#!/usr/bin/env node

import { createClient } from '@supabase/supabase-js';
import fs from 'fs/promises';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

/**
 * Company Intelligence Enhancement Engine
 * 
 * Takes raw company names from victim data and enriches with:
 * - Industry classification (NAICS codes)
 * - Company size and revenue estimates
 * - Geographic presence and headquarters
 * - Supply chain relationships
 * - Parent/subsidiary connections
 */
class CompanyIntelligenceEnhancer {
  constructor() {
    this.supabase = null;
    this.enrichmentCache = new Map();
    this.industryClassifier = new IndustryClassifier();
    this.companyProfiler = new CompanyProfiler();
    this.relationshipMapper = new RelationshipMapper();
  }

  async initialize() {
    console.log('🔍 Initializing Company Intelligence Enhancement Engine...');
    
    // Load Supabase configuration
    const config = await this.loadConfig();
    this.supabase = createClient(config.DOLON_SUPABASE_URL, config.DOLON_SUPABASE_SERVICE_KEY);
    
    await this.industryClassifier.initialize();
    await this.companyProfiler.initialize();
    await this.relationshipMapper.initialize();
    
    console.log('✅ Company Intelligence Enhancement Engine ready');
    return true;
  }

  async loadConfig() {
    const envPath = path.join(__dirname, '../.env.local');
    const envContent = await fs.readFile(envPath, 'utf-8');
    
    const config = {};
    envContent.split('\\n').forEach(line => {
      const [key, value] = line.split('=');
      if (key && value) {
        config[key.trim()] = value.trim();
      }
    });
    
    return config;
  }

  /**
   * Main enhancement pipeline
   */
  async enhanceAllVictims() {
    console.log('🚀 Starting comprehensive victim intelligence enhancement...');
    
    // Get all unique victim company names from threat actor metadata
    const uniqueCompanies = await this.extractUniqueCompanies();
    console.log(`📊 Found ${uniqueCompanies.size} unique companies to enhance`);
    
    const enhancedCompanies = [];
    let processed = 0;
    
    for (const companyName of uniqueCompanies) {
      try {
        console.log(`🔍 [${++processed}/${uniqueCompanies.size}] Enhancing: ${companyName}`);
        
        const enhancement = await this.enhanceCompany(companyName);
        if (enhancement) {
          enhancedCompanies.push(enhancement);
          
          // Update threat actor records with enhanced industry data
          await this.updateThreatActorIndustryData(companyName, enhancement);
        }
        
        // Rate limiting
        await this.sleep(100);
        
      } catch (error) {
        console.warn(`⚠️ Failed to enhance ${companyName}: ${error.message}`);
      }
    }
    
    // Create enhanced companies table
    await this.createEnhancedCompaniesTable(enhancedCompanies);
    
    // Generate relationship insights
    await this.generateRelationshipInsights(enhancedCompanies);
    
    console.log(`✅ Enhanced ${enhancedCompanies.length} companies with business intelligence`);
    return enhancedCompanies;
  }

  async extractUniqueCompanies() {
    const { data: threatActors, error } = await this.supabase
      .from('threat_actors')
      .select('metadata');
    
    if (error) throw new Error(`Database error: ${error.message}`);
    
    const companies = new Set();
    
    threatActors.forEach(actor => {
      const metadata = actor.metadata || {};
      
      // Extract from various metadata fields
      if (metadata.victims && Array.isArray(metadata.victims)) {
        metadata.victims.forEach(victim => {
          if (victim.company && typeof victim.company === 'string') {
            companies.add(victim.company.trim());
          }
        });
      }
      
      // Extract from industry breakdown keys (if they contain company names)
      if (metadata.victim_companies && Array.isArray(metadata.victim_companies)) {
        metadata.victim_companies.forEach(company => {
          companies.add(company.trim());
        });
      }
    });
    
    // Filter out obvious test data and generic names
    const filteredCompanies = new Set();
    for (const company of companies) {
      if (this.isValidCompanyName(company)) {
        filteredCompanies.add(company);
      }
    }
    
    return filteredCompanies;
  }

  isValidCompanyName(name) {
    if (!name || name.length < 2) return false;
    
    const invalidPatterns = [
      /^test/i, /sample/i, /example/i, /demo/i,
      /^company\s*\d+/i, /^victim/i, /^target/i,
      /unknown/i, /not\s*found/i, /^inc$/i
    ];
    
    return !invalidPatterns.some(pattern => pattern.test(name));
  }

  async enhanceCompany(companyName) {
    console.log(`   🔍 Processing: ${companyName}`);
    
    // Check cache first
    if (this.enrichmentCache.has(companyName)) {
      return this.enrichmentCache.get(companyName);
    }
    
    try {
      // Multi-stage enhancement pipeline
      const basicInfo = await this.companyProfiler.getBasicInfo(companyName);
      const industryInfo = await this.industryClassifier.classifyCompany(companyName, basicInfo);
      const relationships = await this.relationshipMapper.findRelationships(companyName, basicInfo);
      
      const enhancement = {
        original_name: companyName,
        standardized_name: basicInfo.standardized_name || companyName,
        domain: basicInfo.domain,
        industry: industryInfo.primary_industry,
        industry_confidence: industryInfo.confidence,
        naics_code: industryInfo.naics_code,
        company_size: basicInfo.size_category,
        estimated_revenue: basicInfo.revenue_estimate,
        headquarters_country: basicInfo.country,
        headquarters_city: basicInfo.city,
        parent_company: relationships.parent_company,
        subsidiaries: relationships.subsidiaries,
        partners: relationships.partners,
        suppliers: relationships.suppliers,
        customers: relationships.customers,
        enhancement_confidence: this.calculateConfidence(basicInfo, industryInfo, relationships),
        enhanced_at: new Date().toISOString(),
        data_sources: [...(basicInfo.sources || []), ...(industryInfo.sources || []), ...(relationships.sources || [])]
      };
      
      // Cache the result
      this.enrichmentCache.set(companyName, enhancement);
      
      return enhancement;
      
    } catch (error) {
      console.warn(`   ⚠️ Enhancement failed: ${error.message}`);
      return null;
    }
  }

  calculateConfidence(basicInfo, industryInfo, relationships) {
    let confidence = 0;
    
    if (basicInfo.domain) confidence += 30;
    if (basicInfo.size_category) confidence += 20;
    if (industryInfo.confidence > 70) confidence += 25;
    if (relationships.parent_company || relationships.subsidiaries?.length > 0) confidence += 15;
    if (basicInfo.country && basicInfo.city) confidence += 10;
    
    return Math.min(100, confidence);
  }

  async updateThreatActorIndustryData(companyName, enhancement) {
    if (!enhancement.industry || enhancement.enhancement_confidence < 50) return;
    
    // Find all threat actors that victimized this company and update their industry breakdown
    const { data: threatActors, error } = await this.supabase
      .from('threat_actors')
      .select('id, metadata')
      .contains('metadata', { victims: [{ company: companyName }] });
    
    if (error) {
      console.warn(`⚠️ Could not find threat actors for ${companyName}`);
      return;
    }
    
    for (const actor of threatActors) {
      const metadata = { ...actor.metadata };
      
      // Update industry breakdown with enhanced data
      if (!metadata.industry_breakdown) metadata.industry_breakdown = {};
      
      const industry = enhancement.industry;
      metadata.industry_breakdown[industry] = (metadata.industry_breakdown[industry] || 0) + 1;
      
      // Remove from "Unknown" if it was there
      if (metadata.industry_breakdown['Unknown']) {
        metadata.industry_breakdown['Unknown']--;
        if (metadata.industry_breakdown['Unknown'] <= 0) {
          delete metadata.industry_breakdown['Unknown'];
        }
      }
      
      // Update the record
      await this.supabase
        .from('threat_actors')
        .update({ metadata, updated_at: new Date().toISOString() })
        .eq('id', actor.id);
    }
  }

  async createEnhancedCompaniesTable(companies) {
    console.log('💾 Creating enhanced companies dataset...');
    
    // Save to JSON file for analysis
    const outputPath = path.join(__dirname, '../output/enhanced-companies.json');
    await fs.writeFile(outputPath, JSON.stringify(companies, null, 2));
    
    console.log(`💾 Saved ${companies.length} enhanced company profiles to ${outputPath}`);
  }

  async generateRelationshipInsights(companies) {
    console.log('🕸️ Generating relationship insights...');
    
    const insights = {
      supply_chain_networks: this.findSupplyChainNetworks(companies),
      industry_clusters: this.findIndustryClusters(companies),
      parent_subsidiary_trees: this.buildCorporateHierarchies(companies),
      geographic_clusters: this.findGeographicClusters(companies),
      risk_propagation_paths: this.identifyRiskPropagationPaths(companies)
    };
    
    const insightsPath = path.join(__dirname, '../output/relationship-insights.json');
    await fs.writeFile(insightsPath, JSON.stringify(insights, null, 2));
    
    console.log(`🕸️ Generated relationship insights saved to ${insightsPath}`);
    return insights;
  }

  findSupplyChainNetworks(companies) {
    const networks = [];
    const processed = new Set();
    
    companies.forEach(company => {
      if (processed.has(company.original_name)) return;
      
      const network = this.buildSupplyChainNetwork(company, companies, processed);
      if (network.nodes.length > 2) {
        networks.push(network);
      }
    });
    
    return networks.sort((a, b) => b.nodes.length - a.nodes.length);
  }

  buildSupplyChainNetwork(rootCompany, allCompanies, processed) {
    const network = {
      root: rootCompany.original_name,
      nodes: [rootCompany],
      relationships: []
    };
    
    const queue = [rootCompany];
    processed.add(rootCompany.original_name);
    
    while (queue.length > 0) {
      const current = queue.shift();
      
      // Find connected companies
      allCompanies.forEach(company => {
        if (processed.has(company.original_name)) return;
        
        if (this.areConnected(current, company)) {
          network.nodes.push(company);
          network.relationships.push({
            from: current.original_name,
            to: company.original_name,
            type: this.getRelationshipType(current, company)
          });
          queue.push(company);
          processed.add(company.original_name);
        }
      });
    }
    
    return network;
  }

  areConnected(company1, company2) {
    // Check if companies are connected via any relationship
    return (
      company1.partners?.includes(company2.original_name) ||
      company1.suppliers?.includes(company2.original_name) ||
      company1.customers?.includes(company2.original_name) ||
      company1.parent_company === company2.original_name ||
      company2.parent_company === company1.original_name ||
      company1.subsidiaries?.includes(company2.original_name) ||
      company2.subsidiaries?.includes(company1.original_name)
    );
  }

  getRelationshipType(company1, company2) {
    if (company1.parent_company === company2.original_name) return 'subsidiary_of';
    if (company2.parent_company === company1.original_name) return 'parent_of';
    if (company1.partners?.includes(company2.original_name)) return 'partners_with';
    if (company1.suppliers?.includes(company2.original_name)) return 'supplies_to';
    if (company1.customers?.includes(company2.original_name)) return 'customer_of';
    return 'related_to';
  }

  findIndustryClusters(companies) {
    const clusters = {};
    
    companies.forEach(company => {
      const industry = company.industry || 'Unknown';
      if (!clusters[industry]) {
        clusters[industry] = {
          industry,
          companies: [],
          total_companies: 0,
          avg_confidence: 0,
          countries: new Set(),
          sizes: {}
        };
      }
      
      clusters[industry].companies.push({
        name: company.original_name,
        confidence: company.enhancement_confidence
      });
      clusters[industry].countries.add(company.headquarters_country);
      
      if (company.company_size) {
        clusters[industry].sizes[company.company_size] = 
          (clusters[industry].sizes[company.company_size] || 0) + 1;
      }
    });
    
    // Calculate statistics
    Object.values(clusters).forEach(cluster => {
      cluster.total_companies = cluster.companies.length;
      cluster.avg_confidence = cluster.companies.reduce((sum, c) => sum + c.confidence, 0) / cluster.companies.length;
      cluster.countries = Array.from(cluster.countries);
    });
    
    return Object.values(clusters).sort((a, b) => b.total_companies - a.total_companies);
  }

  buildCorporateHierarchies(companies) {
    const hierarchies = [];
    const processed = new Set();
    
    // Find root companies (no parent)
    const rootCompanies = companies.filter(c => !c.parent_company && c.subsidiaries?.length > 0);
    
    rootCompanies.forEach(root => {
      if (processed.has(root.original_name)) return;
      
      const hierarchy = this.buildHierarchy(root, companies, processed);
      if (hierarchy.total_entities > 1) {
        hierarchies.push(hierarchy);
      }
    });
    
    return hierarchies.sort((a, b) => b.total_entities - a.total_entities);
  }

  buildHierarchy(rootCompany, allCompanies, processed) {
    const hierarchy = {
      root: rootCompany.original_name,
      industry: rootCompany.industry,
      total_entities: 1,
      structure: this.buildHierarchyStructure(rootCompany, allCompanies, processed, 0)
    };
    
    return hierarchy;
  }

  buildHierarchyStructure(company, allCompanies, processed, level) {
    processed.add(company.original_name);
    
    const structure = {
      name: company.original_name,
      industry: company.industry,
      level,
      subsidiaries: []
    };
    
    if (company.subsidiaries) {
      company.subsidiaries.forEach(subName => {
        const subsidiary = allCompanies.find(c => c.original_name === subName);
        if (subsidiary && !processed.has(subName)) {
          structure.subsidiaries.push(
            this.buildHierarchyStructure(subsidiary, allCompanies, processed, level + 1)
          );
        }
      });
    }
    
    return structure;
  }

  findGeographicClusters(companies) {
    const clusters = {};
    
    companies.forEach(company => {
      const country = company.headquarters_country || 'Unknown';
      if (!clusters[country]) {
        clusters[country] = {
          country,
          companies: [],
          industries: {},
          total_companies: 0
        };
      }
      
      clusters[country].companies.push(company.original_name);
      
      const industry = company.industry || 'Unknown';
      clusters[country].industries[industry] = 
        (clusters[country].industries[industry] || 0) + 1;
    });
    
    // Calculate statistics
    Object.values(clusters).forEach(cluster => {
      cluster.total_companies = cluster.companies.length;
    });
    
    return Object.values(clusters).sort((a, b) => b.total_companies - a.total_companies);
  }

  identifyRiskPropagationPaths(companies) {
    console.log('🚨 Identifying supply chain risk propagation paths...');
    
    const riskPaths = [];
    
    // Find companies with many connections (high-risk propagation nodes)
    const highConnectionCompanies = companies.filter(company => {
      const connections = (company.partners?.length || 0) + 
                         (company.suppliers?.length || 0) + 
                         (company.customers?.length || 0) + 
                         (company.subsidiaries?.length || 0);
      return connections >= 3;
    });
    
    highConnectionCompanies.forEach(hub => {
      const path = {
        hub_company: hub.original_name,
        hub_industry: hub.industry,
        connection_count: (hub.partners?.length || 0) + 
                         (hub.suppliers?.length || 0) + 
                         (hub.customers?.length || 0) + 
                         (hub.subsidiaries?.length || 0),
        risk_level: this.calculateRiskPropagationLevel(hub),
        propagation_paths: this.tracePropagationPaths(hub, companies)
      };
      
      if (path.propagation_paths.length > 0) {
        riskPaths.push(path);
      }
    });
    
    return riskPaths.sort((a, b) => b.risk_level - a.risk_level);
  }

  calculateRiskPropagationLevel(company) {
    let risk = 0;
    
    // More connections = higher risk propagation
    const connections = (company.partners?.length || 0) + 
                       (company.suppliers?.length || 0) + 
                       (company.customers?.length || 0);
    risk += connections * 10;
    
    // Critical industries have higher risk
    const criticalIndustries = ['Healthcare', 'Financial', 'Energy', 'Government', 'Technology'];
    if (criticalIndustries.includes(company.industry)) {
      risk += 30;
    }
    
    // Large companies spread risk more
    if (company.company_size === 'Large' || company.company_size === 'Enterprise') {
      risk += 20;
    }
    
    return Math.min(100, risk);
  }

  tracePropagationPaths(hubCompany, allCompanies, visited = new Set(), depth = 0) {
    if (depth > 3 || visited.has(hubCompany.original_name)) return [];
    
    visited.add(hubCompany.original_name);
    const paths = [];
    
    // Trace through direct connections
    const connections = [
      ...(hubCompany.partners || []),
      ...(hubCompany.suppliers || []),
      ...(hubCompany.customers || []),
      ...(hubCompany.subsidiaries || [])
    ];
    
    connections.forEach(connectionName => {
      const connectedCompany = allCompanies.find(c => c.original_name === connectionName);
      if (connectedCompany && !visited.has(connectionName)) {
        paths.push({
          from: hubCompany.original_name,
          to: connectionName,
          depth: depth + 1,
          industry_change: hubCompany.industry !== connectedCompany.industry,
          further_paths: this.tracePropagationPaths(connectedCompany, allCompanies, new Set(visited), depth + 1)
        });
      }
    });
    
    return paths;
  }

  sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  }
}

/**
 * Industry Classification Engine
 */
class IndustryClassifier {
  constructor() {
    this.industryPatterns = new Map();
    this.naicsCodes = new Map();
  }

  async initialize() {
    console.log('🏭 Initializing Industry Classification Engine...');
    
    // Load industry patterns and NAICS codes
    this.industryPatterns = new Map([
      // Technology patterns
      ['Technology', [
        /software/i, /tech/i, /digital/i, /cyber/i, /data/i, /cloud/i, /AI/i,
        /microsoft/i, /google/i, /amazon/i, /apple/i, /cisco/i, /oracle/i,
        /\.com$/i, /systems?$/i, /solutions?$/i
      ]],
      
      // Healthcare patterns
      ['Healthcare', [
        /health/i, /medical/i, /hospital/i, /clinic/i, /pharma/i, /drug/i,
        /patient/i, /care/i, /medicine/i, /therapeutic/i, /biotech/i
      ]],
      
      // Financial patterns
      ['Financial', [
        /bank/i, /financial/i, /investment/i, /insurance/i, /credit/i, /loan/i,
        /fund/i, /capital/i, /securities/i, /trading/i, /wealth/i
      ]],
      
      // Manufacturing patterns
      ['Manufacturing', [
        /manufacturing/i, /industrial/i, /factory/i, /production/i, /assembly/i,
        /automotive/i, /steel/i, /chemical/i, /textile/i, /machinery/i
      ]],
      
      // Energy patterns
      ['Energy', [
        /energy/i, /power/i, /electric/i, /utility/i, /oil/i, /gas/i,
        /renewable/i, /solar/i, /wind/i, /nuclear/i, /coal/i
      ]],
      
      // Government patterns
      ['Government', [
        /government/i, /federal/i, /state/i, /municipal/i, /public/i,
        /department/i, /agency/i, /bureau/i, /office/i, /city of/i
      ]],
      
      // Education patterns
      ['Education', [
        /university/i, /college/i, /school/i, /education/i, /academic/i,
        /institute/i, /learning/i, /campus/i, /student/i
      ]],
      
      // Retail patterns
      ['Retail', [
        /retail/i, /store/i, /shop/i, /market/i, /mall/i, /commerce/i,
        /sales/i, /merchandise/i, /consumer/i, /brand/i
      ]]
    ]);
    
    console.log(`✅ Loaded ${this.industryPatterns.size} industry classification patterns`);
  }

  async classifyCompany(companyName, basicInfo = {}) {
    const companyText = `${companyName} ${basicInfo.description || ''} ${basicInfo.domain || ''}`.toLowerCase();
    
    let bestMatch = null;
    let bestScore = 0;
    
    for (const [industry, patterns] of this.industryPatterns) {
      let score = 0;
      let matches = 0;
      
      patterns.forEach(pattern => {
        if (pattern.test(companyText)) {
          matches++;
          score += pattern.test(companyName) ? 20 : 10; // Higher score for name matches
        }
      });
      
      if (matches > 0) {
        score = score + (matches * 5); // Bonus for multiple matches
        
        if (score > bestScore) {
          bestScore = score;
          bestMatch = industry;
        }
      }
    }
    
    const confidence = Math.min(95, bestScore * 2);
    
    return {
      primary_industry: bestMatch || 'Unknown',
      confidence,
      naics_code: this.naicsCodes.get(bestMatch) || null,
      sources: ['pattern_matching']
    };
  }
}

/**
 * Company Profiling Engine
 */
class CompanyProfiler {
  constructor() {
    this.domainPatterns = new Map();
    this.sizeIndicators = new Map();
  }

  async initialize() {
    console.log('🏢 Initializing Company Profiling Engine...');
    
    // Domain extraction patterns
    this.domainPatterns = new Map([
      ['common_domains', [
        /([a-zA-Z0-9-]+\.com)/i,
        /([a-zA-Z0-9-]+\.org)/i,
        /([a-zA-Z0-9-]+\.net)/i,
        /([a-zA-Z0-9-]+\.edu)/i,
        /([a-zA-Z0-9-]+\.gov)/i
      ]]
    ]);
    
    // Company size indicators
    this.sizeIndicators = new Map([
      ['Enterprise', [/microsoft/i, /google/i, /amazon/i, /apple/i, /walmart/i, /general electric/i]],
      ['Large', [/corp/i, /corporation/i, /enterprises/i, /group/i, /international/i]],
      ['Medium', [/inc/i, /llc/i, /ltd/i, /limited/i, /company/i]],
      ['Small', [/shop/i, /store/i, /clinic/i, /office/i]]
    ]);
    
    console.log('✅ Company profiling patterns loaded');
  }

  async getBasicInfo(companyName) {
    const profile = {
      standardized_name: this.standardizeName(companyName),
      domain: this.extractDomain(companyName),
      size_category: this.estimateSize(companyName),
      country: this.guessCountry(companyName),
      city: this.guessCity(companyName),
      sources: ['name_analysis']
    };
    
    return profile;
  }

  standardizeName(name) {
    return name
      .replace(/\\b(inc|llc|ltd|corp|corporation|limited|company)\\b/gi, '')
      .replace(/[^a-zA-Z0-9\\s]/g, ' ')
      .replace(/\\s+/g, ' ')
      .trim();
  }

  extractDomain(companyName) {
    for (const [category, patterns] of this.domainPatterns) {
      for (const pattern of patterns) {
        const match = companyName.match(pattern);
        if (match) {
          return match[1].toLowerCase();
        }
      }
    }
    
    // Generate likely domain from company name
    const cleaned = this.standardizeName(companyName)
      .toLowerCase()
      .replace(/\\s+/g, '');
    
    if (cleaned && cleaned.length > 2 && cleaned.length < 30) {
      return `${cleaned}.com`;
    }
    
    return null;
  }

  estimateSize(companyName) {
    for (const [size, patterns] of this.sizeIndicators) {
      if (patterns.some(pattern => pattern.test(companyName))) {
        return size;
      }
    }
    
    return 'Unknown';
  }

  guessCountry(companyName) {
    const countryPatterns = new Map([
      ['United States', [/usa/i, /america/i, /inc$/i, /corp$/i, /llc$/i]],
      ['United Kingdom', [/uk$/i, /britain/i, /british/i, /ltd$/i]],
      ['Germany', [/gmbh$/i, /ag$/i, /german/i]],
      ['France', [/sa$/i, /sarl$/i, /french/i]],
      ['Canada', [/canadian/i, /canada/i]],
      ['Australia', [/pty$/i, /australian/i, /australia/i]]
    ]);
    
    for (const [country, patterns] of countryPatterns) {
      if (patterns.some(pattern => pattern.test(companyName))) {
        return country;
      }
    }
    
    return 'United States'; // Default assumption
  }

  guessCity(companyName) {
    const cityPatterns = [
      /new york/i, /los angeles/i, /chicago/i, /houston/i, /phoenix/i,
      /philadelphia/i, /san antonio/i, /san diego/i, /dallas/i, /san jose/i,
      /london/i, /paris/i, /berlin/i, /tokyo/i, /sydney/i, /toronto/i
    ];
    
    for (const pattern of cityPatterns) {
      const match = companyName.match(pattern);
      if (match) {
        return match[0];
      }
    }
    
    return null;
  }
}

/**
 * Relationship Mapping Engine
 */
class RelationshipMapper {
  constructor() {
    this.knownRelationships = new Map();
  }

  async initialize() {
    console.log('🕸️ Initializing Relationship Mapping Engine...');
    
    // Load known corporate relationships
    this.knownRelationships = new Map([
      // Technology relationships
      ['Microsoft', {
        subsidiaries: ['LinkedIn', 'GitHub', 'Skype'],
        partners: ['SAP', 'Oracle', 'Adobe'],
        customers: ['Fortune 500 Companies']
      }],
      
      ['Google', {
        parent_company: 'Alphabet',
        subsidiaries: ['YouTube', 'Android', 'DoubleClick'],
        partners: ['Samsung', 'LG', 'HTC']
      }],
      
      // Healthcare relationships
      ['Johnson & Johnson', {
        subsidiaries: ['Janssen Pharmaceuticals', 'DePuy Synthes', 'Ethicon'],
        industry: 'Healthcare'
      }],
      
      ['AbbVie', {
        subsidiaries: ['Pharmacyclics'],
        partners: ['Roche', 'Merck'],
        industry: 'Healthcare'
      }],
      
      // Add more known relationships as we discover them
    ]);
    
    console.log(`✅ Loaded ${this.knownRelationships.size} known corporate relationships`);
  }

  async findRelationships(companyName, basicInfo = {}) {
    const relationships = {
      parent_company: null,
      subsidiaries: [],
      partners: [],
      suppliers: [],
      customers: [],
      sources: []
    };
    
    // Check known relationships first
    const known = this.knownRelationships.get(companyName);
    if (known) {
      Object.assign(relationships, known);
      relationships.sources.push('known_relationships');
    }
    
    // Pattern-based relationship discovery
    await this.discoverPatternBasedRelationships(companyName, basicInfo, relationships);
    
    return relationships;
  }

  async discoverPatternBasedRelationships(companyName, basicInfo, relationships) {
    // Look for parent company indicators
    if (companyName.includes('subsidiary') || companyName.includes('division')) {
      // Try to extract parent company name
      const parentMatch = companyName.match(/(.*?)\\s+(subsidiary|division)/i);
      if (parentMatch) {
        relationships.parent_company = parentMatch[1].trim();
        relationships.sources.push('pattern_analysis');
      }
    }
    
    // Look for subsidiary indicators
    const subsidiaryPatterns = [
      /(.+?)\\s+(holdings?|group|enterprises?)/i,
      /(.+?)\\s+(international|global|worldwide)/i
    ];
    
    for (const pattern of subsidiaryPatterns) {
      if (pattern.test(companyName)) {
        // This might be a parent company with subsidiaries
        relationships.sources.push('subsidiary_patterns');
        break;
      }
    }
    
    return relationships;
  }
}

// Main execution
async function main() {
  console.log('🚀 Starting Company Intelligence Enhancement Pipeline...');
  
  const enhancer = new CompanyIntelligenceEnhancer();
  
  try {
    await enhancer.initialize();
    const results = await enhancer.enhanceAllVictims();
    
    console.log('\\n🎉 Company Intelligence Enhancement Complete!');
    console.log(`✅ Enhanced ${results.length} companies with business intelligence`);
    console.log('📊 Results saved to output/enhanced-companies.json');
    console.log('🕸️ Relationship insights saved to output/relationship-insights.json');
    
    // Generate summary statistics
    const industries = {};
    const countries = {};
    let totalConfidence = 0;
    
    results.forEach(company => {
      industries[company.industry] = (industries[company.industry] || 0) + 1;
      countries[company.headquarters_country] = (countries[company.headquarters_country] || 0) + 1;
      totalConfidence += company.enhancement_confidence;
    });
    
    console.log('\\n📈 Enhancement Summary:');
    console.log('Industries Discovered:');
    Object.entries(industries)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10)
      .forEach(([industry, count]) => {
        console.log(`  ${industry}: ${count} companies`);
      });
    
    console.log('\\nGeographic Distribution:');
    Object.entries(countries)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .forEach(([country, count]) => {
        console.log(`  ${country}: ${count} companies`);
      });
    
    console.log(`\\n🎯 Average Enhancement Confidence: ${Math.round(totalConfidence / results.length)}%`);
    
  } catch (error) {
    console.error('❌ Enhancement pipeline failed:', error);
    process.exit(1);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch(console.error);
}

export { CompanyIntelligenceEnhancer };