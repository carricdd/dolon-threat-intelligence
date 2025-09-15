import axios from 'axios';
import fs from 'fs-extra';
import { logger } from '../utils/logger.js';

export class OllamaClient {
  constructor(options = {}) {
    this.baseURL = options.baseURL || process.env.OLLAMA_ENDPOINT || 'http://localhost:11434';
    this.model = options.model || process.env.OLLAMA_MODEL || 'gpt-oss:latest';
    this.timeout = options.timeout || 120000; // 2 minutes for larger models
    this.knowledgeBase = new Map();
    this.analysisPatterns = new Map();
  }

  async initialize() {
    try {
      // Check if Ollama is running
      const { data } = await axios.get(`${this.baseURL}/api/tags`, {
        timeout: 5000
      });
      
      // Check if our model is available
      const modelAvailable = data.models.some(m => m.name === this.model);
      
      if (!modelAvailable) {
        logger.warn(`Model ${this.model} not found. Available models:`, 
          data.models.map(m => m.name));
        
        // Try to pull the model
        await this.pullModel(this.model);
      }
      
      // Load knowledge base and patterns
      await this.loadKnowledgeBase();
      await this.loadAnalysisPatterns();
      
      logger.info(`Ollama client initialized with model: ${this.model}`);
      return true;
    } catch (error) {
      logger.error('Failed to initialize Ollama client:', error.message);
      return false;
    }
  }

  async pullModel(modelName) {
    logger.info(`Pulling model: ${modelName}`);
    
    try {
      const response = await axios.post(`${this.baseURL}/api/pull`, {
        name: modelName
      }, {
        timeout: 300000, // 5 minutes
        responseType: 'stream'
      });
      
      // Stream the pull progress
      response.data.on('data', (chunk) => {
        try {
          const data = JSON.parse(chunk.toString());
          if (data.status) {
            process.stdout.write(`\r${data.status}`);
          }
        } catch (e) {
          // Ignore JSON parse errors for streaming data
        }
      });
      
      return new Promise((resolve, reject) => {
        response.data.on('end', () => {
          console.log(`\nModel ${modelName} pulled successfully`);
          resolve(true);
        });
        
        response.data.on('error', (error) => {
          logger.error(`Failed to pull model ${modelName}:`, error);
          reject(error);
        });
      });
    } catch (error) {
      logger.error(`Failed to pull model ${modelName}:`, error);
      throw error;
    }
  }

  async loadKnowledgeBase() {
    const knowledgePath = 'data/llm/knowledge-base.json';
    
    if (await fs.pathExists(knowledgePath)) {
      try {
        const knowledge = await fs.readJson(knowledgePath);
        this.knowledgeBase = new Map(Object.entries(knowledge));
        logger.info(`Loaded ${this.knowledgeBase.size} knowledge entries`);
      } catch (error) {
        logger.error('Failed to load knowledge base:', error);
      }
    } else {
      // Initialize with default knowledge
      await this.createDefaultKnowledgeBase();
    }
  }

  async loadAnalysisPatterns() {
    const patternsPath = 'data/llm/analysis-patterns.json';
    
    if (await fs.pathExists(patternsPath)) {
      try {
        const patterns = await fs.readJson(patternsPath);
        this.analysisPatterns = new Map(Object.entries(patterns));
        logger.info(`Loaded ${this.analysisPatterns.size} analysis patterns`);
      } catch (error) {
        logger.error('Failed to load analysis patterns:', error);
      }
    } else {
      // Initialize with default patterns
      await this.createDefaultAnalysisPatterns();
    }
  }

  async createDefaultKnowledgeBase() {
    const defaultKnowledge = {
      threatActorCategories: {
        'ransomware': 'Groups that deploy ransomware for financial gain',
        'apt': 'Advanced Persistent Threat groups, usually nation-state sponsored',
        'cybercriminal': 'Financially motivated criminal organizations',
        'hacktivism': 'Ideologically motivated groups'
      },
      industryRisks: {
        'healthcare': 'High-value target due to sensitive data and critical operations',
        'financial': 'Targeted for direct financial access and valuable customer data',
        'government': 'Nation-state targets for espionage and disruption',
        'education': 'Often targeted due to weaker security posture'
      },
      commonTTPs: {
        'phishing': 'Most common initial access vector',
        'rdp_compromise': 'Common lateral movement technique',
        'credential_dumping': 'Used to escalate privileges',
        'data_exfiltration': 'Final stage before ransomware deployment'
      }
    };
    
    await fs.ensureDir('data/llm');
    await fs.writeJson('data/llm/knowledge-base.json', defaultKnowledge);
    this.knowledgeBase = new Map(Object.entries(defaultKnowledge));
  }

  async createDefaultAnalysisPatterns() {
    const defaultPatterns = {
      threatAssessment: `
Analyze the threat landscape for the given target:

1. INDUSTRY ANALYSIS:
   - What threat groups typically target this industry?
   - What are the common attack vectors?
   - What is the typical impact of attacks?

2. TECHNOLOGY ASSESSMENT:
   - What vulnerabilities exist in the technology stack?
   - Are there any known exploits being used?
   - What are the defensive gaps?

3. THREAT ACTOR CORRELATION:
   - Which groups have targeted similar organizations?
   - What are their typical TTPs?
   - What is their current activity level?

4. RISK PRIORITIZATION:
   - What are the highest priority threats?
   - What should be defended first?
   - What are the key indicators to monitor?
      `,
      
      incidentAnalysis: `
Analyze this security incident:

1. ATTRIBUTION:
   - What threat group is likely responsible?
   - What evidence supports this attribution?
   - What are their known capabilities?

2. ATTACK CHAIN:
   - How did the attackers gain initial access?
   - What was their lateral movement pattern?
   - What was their ultimate objective?

3. IMPACT ASSESSMENT:
   - What systems were compromised?
   - What data was potentially accessed?
   - What is the business impact?

4. RESPONSE RECOMMENDATIONS:
   - What immediate containment actions are needed?
   - What evidence should be preserved?
   - What long-term improvements are needed?
      `,
      
      customerRiskProfile: `
Create a risk profile for this customer:

1. THREAT LANDSCAPE:
   - What threats target their industry?
   - What geographic risks do they face?
   - What is their attack surface?

2. VULNERABILITY ASSESSMENT:
   - What technologies do they use?
   - What are the known vulnerabilities?
   - What is their security maturity?

3. THREAT INTELLIGENCE:
   - Have they been mentioned by threat groups?
   - Are there indicators of targeting?
   - What attacks have hit similar companies?

4. RECOMMENDATIONS:
   - What are the priority security improvements?
   - What threat hunting should they focus on?
   - What indicators should they monitor?
      `
    };
    
    await fs.ensureDir('data/llm');
    await fs.writeJson('data/llm/analysis-patterns.json', defaultPatterns);
    this.analysisPatterns = new Map(Object.entries(defaultPatterns));
  }

  async query(prompt, options = {}) {
    try {
      const response = await axios.post(`${this.baseURL}/api/generate`, {
        model: this.model,
        prompt: prompt,
        stream: false,
        options: {
          temperature: options.temperature || 0.7,
          top_p: options.top_p || 0.9,
          top_k: options.top_k || 40
        }
      }, {
        timeout: this.timeout
      });
      
      return response.data.response;
    } catch (error) {
      logger.error('Ollama query failed:', error.message);
      throw error;
    }
  }

  async analyzeThreat(customerData, threatContext, analysisType = 'threatAssessment') {
    const pattern = this.analysisPatterns.get(analysisType);
    
    if (!pattern) {
      throw new Error(`Unknown analysis type: ${analysisType}`);
    }
    
    const prompt = this.buildAnalysisPrompt(pattern, customerData, threatContext);
    
    try {
      const response = await this.query(prompt, {
        temperature: 0.3 // Lower temperature for more focused analysis
      });
      
      return this.parseAnalysisResponse(response, analysisType);
    } catch (error) {
      logger.error('Threat analysis failed:', error);
      throw error;
    }
  }

  buildAnalysisPrompt(pattern, customerData, threatContext) {
    const knowledge = this.getRelevantKnowledge(customerData);
    
    // Simplified prompt for better performance with larger models
    return `
You are Dolon, a cybersecurity threat intelligence analyst.

TARGET: ${customerData.companyName || 'Organization'} (${customerData.industry || 'Unknown'} industry)
ATTACK PATTERN: ${customerData.attackVectors ? customerData.attackVectors.join(', ') : 'Unknown'}

ACTIVE THREAT GROUPS:
${threatContext.map(t => `- ${t.groupName}: ${t.recentActivity ? 'ACTIVE' : 'Dormant'} (targets: ${t.targetIndustries.join(', ')})`).join('\n')}

ANALYSIS NEEDED:
1. Which threat groups likely targeted this organization?
2. What are the key risks and recommendations?
3. What should they monitor for?

Keep response concise and actionable. Use clear headings.
    `;
  }

  getRelevantKnowledge(customerData) {
    let knowledge = '';
    
    // Add industry-specific knowledge
    if (customerData.industry) {
      const industryKnowledge = this.knowledgeBase.get('industryRisks');
      if (industryKnowledge && industryKnowledge[customerData.industry.toLowerCase()]) {
        knowledge += `Industry Risk (${customerData.industry}): ${industryKnowledge[customerData.industry.toLowerCase()]}\n`;
      }
    }
    
    // Add general threat knowledge
    const threatCategories = this.knowledgeBase.get('threatActorCategories');
    if (threatCategories) {
      knowledge += '\nThreat Actor Categories:\n';
      Object.entries(threatCategories).forEach(([category, description]) => {
        knowledge += `- ${category}: ${description}\n`;
      });
    }
    
    return knowledge;
  }

  parseAnalysisResponse(response, analysisType) {
    // Extract structured information from the response
    const sections = response.split(/(?=^[A-Z\s]+:)/m).filter(s => s.trim());
    
    const analysis = {
      type: analysisType,
      timestamp: new Date().toISOString(),
      model: this.model,
      sections: {},
      rawResponse: response
    };
    
    sections.forEach(section => {
      const lines = section.trim().split('\n');
      const title = lines[0].replace(':', '').trim().toLowerCase();
      const content = lines.slice(1).join('\n').trim();
      
      analysis.sections[title] = content;
    });
    
    return analysis;
  }

  async analyzeIOCs(iocs, contextData = {}) {
    const prompt = `
You are Dolon, a cybersecurity threat intelligence analyst. Analyze these Indicators of Compromise (IoCs):

IOCs TO ANALYZE:
${JSON.stringify(iocs, null, 2)}

CONTEXT:
${JSON.stringify(contextData, null, 2)}

For each IoC, provide:
1. THREAT ASSESSMENT: What threat groups use this IoC?
2. CONFIDENCE LEVEL: How confident are you in the attribution?
3. CAMPAIGN CORRELATION: Is this part of a known campaign?
4. DEFENSIVE ACTIONS: What should security teams do?

Focus on actionable intelligence for threat hunting and defense.
    `;
    
    try {
      const response = await this.query(prompt, { temperature: 0.3 });
      return this.parseAnalysisResponse(response, 'iocAnalysis');
    } catch (error) {
      logger.error('IoC analysis failed:', error);
      throw error;
    }
  }

  async correlateAttacks(attacks, customerContext = {}) {
    const prompt = `
You are Dolon, analyzing attack patterns for correlations and trends.

RECENT ATTACKS:
${JSON.stringify(attacks, null, 2)}

CUSTOMER CONTEXT:
${JSON.stringify(customerContext, null, 2)}

Analyze these attacks for:
1. PATTERN RECOGNITION: What common patterns exist?
2. THREAT GROUP BEHAVIOR: Which groups show similar TTPs?
3. TARGET SELECTION: What targeting criteria do you observe?
4. TIMING ANALYSIS: Are there temporal patterns?
5. CUSTOMER RELEVANCE: How do these patterns relate to the customer?

Provide specific, actionable insights for threat hunting and prevention.
    `;
    
    try {
      const response = await this.query(prompt, { temperature: 0.4 });
      return this.parseAnalysisResponse(response, 'attackCorrelation');
    } catch (error) {
      logger.error('Attack correlation failed:', error);
      throw error;
    }
  }

  async generateThreatBrief(threatData, timeframe = '7 days') {
    const prompt = `
You are Dolon, creating a concise threat intelligence brief.

THREAT DATA (Last ${timeframe}):
${JSON.stringify(threatData, null, 2)}

Create a executive-level threat brief including:

1. EXECUTIVE SUMMARY (2-3 sentences)
2. KEY THREATS (Top 3 most critical)
3. INDUSTRY IMPACT (Sector-specific risks)
4. ACTIONABLE RECOMMENDATIONS (3-5 specific actions)
5. THREAT HUNTING PRIORITIES (What to look for)

Keep it concise, actionable, and focused on business impact.
    `;
    
    try {
      const response = await this.query(prompt, { temperature: 0.2 });
      return this.parseAnalysisResponse(response, 'threatBrief');
    } catch (error) {
      logger.error('Threat brief generation failed:', error);
      throw error;
    }
  }

  async updateKnowledgeBase(newKnowledge) {
    // Merge new knowledge with existing
    Object.entries(newKnowledge).forEach(([key, value]) => {
      this.knowledgeBase.set(key, value);
    });
    
    // Save to file
    const knowledgeObject = Object.fromEntries(this.knowledgeBase);
    await fs.writeJson('data/llm/knowledge-base.json', knowledgeObject);
    
    logger.info('Knowledge base updated');
  }

  async trainFromClaudeResponse(claudeAnalysis, context) {
    // Extract patterns from Claude's analysis for local model training
    const trainingData = {
      timestamp: new Date().toISOString(),
      context: context,
      claudeAnalysis: claudeAnalysis,
      patterns: this.extractAnalysisPatterns(claudeAnalysis)
    };
    
    // Store training data for future fine-tuning
    const trainingPath = 'data/llm/training-data.jsonl';
    await fs.ensureFile(trainingPath);
    await fs.appendFile(trainingPath, JSON.stringify(trainingData) + '\n');
    
    logger.info('Training data collected from Claude analysis');
    return trainingData;
  }

  extractAnalysisPatterns(analysis) {
    // Extract structured patterns from Claude's analysis
    return {
      reasoningSteps: this.extractReasoningSteps(analysis),
      conclusionPatterns: this.extractConclusionPatterns(analysis),
      recommendationStyle: this.extractRecommendationStyle(analysis)
    };
  }

  extractReasoningSteps(analysis) {
    // Extract logical reasoning steps
    const steps = [];
    const lines = analysis.split('\n');
    
    for (const line of lines) {
      if (line.match(/^\d+\.|^-|^•/)) {
        steps.push(line.trim());
      }
    }
    
    return steps;
  }

  extractConclusionPatterns(analysis) {
    // Extract how conclusions are formed
    const conclusions = [];
    const lines = analysis.split('\n');
    
    for (const line of lines) {
      if (line.toLowerCase().includes('therefore') || 
          line.toLowerCase().includes('conclusion') ||
          line.toLowerCase().includes('assessment')) {
        conclusions.push(line.trim());
      }
    }
    
    return conclusions;
  }

  extractRecommendationStyle(analysis) {
    // Extract recommendation patterns
    const recommendations = [];
    const lines = analysis.split('\n');
    
    for (const line of lines) {
      if (line.toLowerCase().includes('recommend') ||
          line.toLowerCase().includes('should') ||
          line.toLowerCase().includes('suggest')) {
        recommendations.push(line.trim());
      }
    }
    
    return recommendations;
  }

  async getModelStatus() {
    try {
      const response = await axios.get(`${this.baseURL}/api/tags`);
      return {
        available: true,
        models: response.data.models,
        currentModel: this.model,
        knowledgeBaseSize: this.knowledgeBase.size,
        analysisPatternsCount: this.analysisPatterns.size
      };
    } catch (error) {
      return {
        available: false,
        error: error.message
      };
    }
  }
}