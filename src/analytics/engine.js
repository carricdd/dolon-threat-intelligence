import fs from 'fs-extra';
import path from 'path';
import { logger } from '../utils/logger.js';

export class AnalyticsEngine {
  constructor(config) {
    this.config = config;
    this.analysisResults = new Map();
    this.patterns = new Map();
  }

  async initialize() {
    await fs.ensureDir('data/analytics');
    await this.loadAnalysisPatterns();
    logger.info('Analytics engine initialized');
  }

  async loadAnalysisPatterns() {
    try {
      const patternsPath = 'data/analytics/patterns.json';
      if (await fs.pathExists(patternsPath)) {
        const patterns = await fs.readJson(patternsPath);
        this.patterns = new Map(Object.entries(patterns));
      } else {
        await this.createDefaultPatterns();
      }
    } catch (error) {
      logger.warn('Could not load analysis patterns:', error);
    }
  }

  async createDefaultPatterns() {
    const defaultPatterns = {
      'breach-indicators': {
        keywords: ['data breach', 'compromised', 'exposed records', 'unauthorized access'],
        severity: 'high',
        category: 'breaches'
      },
      'apt-indicators': {
        keywords: ['advanced persistent threat', 'apt', 'nation-state', 'targeted attack'],
        severity: 'critical',
        category: 'actors'
      },
      'malware-families': {
        keywords: ['ransomware', 'trojan', 'backdoor', 'botnet', 'worm'],
        severity: 'high',
        category: 'ttps'
      },
      'vulnerability-exploitation': {
        keywords: ['zero-day', 'exploit', 'cve-', 'vulnerability'],
        severity: 'high',
        category: 'ttps'
      },
      'industry-targeting': {
        keywords: ['healthcare', 'financial', 'government', 'critical infrastructure'],
        severity: 'medium',
        category: 'trends'
      }
    };

    await fs.writeJson('data/analytics/patterns.json', defaultPatterns, { spaces: 2 });
    this.patterns = new Map(Object.entries(defaultPatterns));
  }

  startContinuousAnalysis() {
    // Set up periodic analysis
    setInterval(() => {
      this.analyzeAll();
    }, this.config.get('analytics.analysisInterval') || 1800000); // 30 minutes

    logger.info('Continuous analysis started');
  }

  async analyzeAll() {
    try {
      const processedDir = path.join(this.config.get('ingestion.resourcesDir'), 'processed');
      const files = await fs.readdir(processedDir);
      
      const analysisResults = [];
      
      for (const file of files) {
        const filePath = path.join(processedDir, file);
        const analysis = await this.analyzeFile(filePath);
        analysisResults.push({ file, analysis });
      }

      // Generate insights from all analyses
      const insights = this.generateInsights(analysisResults);
      
      // Save analysis results
      await this.saveAnalysisResults({
        timestamp: new Date().toISOString(),
        files: analysisResults,
        insights
      });

      logger.info(`Analyzed ${files.length} files`);
      return insights;

    } catch (error) {
      logger.error('Error during analysis:', error);
      throw error;
    }
  }

  async analyzeFile(filePath) {
    try {
      const stats = await fs.stat(filePath);
      let content;

      if (stats.size > 10 * 1024 * 1024) { // Skip files larger than 10MB
        logger.warn(`Skipping large file: ${filePath}`);
        return { skipped: true, reason: 'file too large' };
      }

      const ext = path.extname(filePath).toLowerCase();
      
      if (ext === '.json') {
        content = await fs.readJson(filePath);
      } else {
        content = await fs.readFile(filePath, 'utf8');
      }

      return this.performAnalysis(content, path.basename(filePath));

    } catch (error) {
      logger.error(`Error analyzing file ${filePath}:`, error);
      return { error: error.message };
    }
  }

  performAnalysis(content, filename) {
    const contentStr = typeof content === 'string' ? content : JSON.stringify(content);
    const lowerContent = contentStr.toLowerCase();
    
    const analysis = {
      filename,
      timestamp: new Date().toISOString(),
      categories: [],
      severity: 'low',
      riskScore: 0,
      keyFindings: [],
      matchedPatterns: [],
      entities: {
        ips: this.extractIPs(contentStr),
        domains: this.extractDomains(contentStr),
        hashes: this.extractHashes(contentStr),
        cves: this.extractCVEs(contentStr)
      }
    };

    // Pattern matching
    for (const [patternName, pattern] of this.patterns) {
      const matches = pattern.keywords.filter(keyword => 
        lowerContent.includes(keyword.toLowerCase())
      );
      
      if (matches.length > 0) {
        analysis.matchedPatterns.push({
          pattern: patternName,
          matches,
          severity: pattern.severity,
          category: pattern.category
        });
        
        if (!analysis.categories.includes(pattern.category)) {
          analysis.categories.push(pattern.category);
        }
        
        // Update severity
        if (this.getSeverityLevel(pattern.severity) > this.getSeverityLevel(analysis.severity)) {
          analysis.severity = pattern.severity;
        }
      }
    }

    // Calculate risk score
    analysis.riskScore = this.calculateRiskScore(analysis);
    
    // Generate key findings
    analysis.keyFindings = this.generateKeyFindings(analysis, contentStr);

    return analysis;
  }

  extractIPs(content) {
    const ipRegex = /\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g;
    return [...new Set(content.match(ipRegex) || [])];
  }

  extractDomains(content) {
    const domainRegex = /\b[a-zA-Z0-9-]+\.[a-zA-Z]{2,}\b/g;
    return [...new Set(content.match(domainRegex) || [])].filter(domain => 
      !domain.includes('example.') && !domain.includes('test.')
    );
  }

  extractHashes(content) {
    const md5Regex = /\b[a-fA-F0-9]{32}\b/g;
    const sha1Regex = /\b[a-fA-F0-9]{40}\b/g;
    const sha256Regex = /\b[a-fA-F0-9]{64}\b/g;
    
    return [
      ...(content.match(md5Regex) || []),
      ...(content.match(sha1Regex) || []),
      ...(content.match(sha256Regex) || [])
    ];
  }

  extractCVEs(content) {
    const cveRegex = /CVE-\d{4}-\d{4,}/gi;
    return [...new Set(content.match(cveRegex) || [])];
  }

  getSeverityLevel(severity) {
    const levels = { low: 1, medium: 2, high: 3, critical: 4 };
    return levels[severity] || 1;
  }

  calculateRiskScore(analysis) {
    let score = 0;
    
    // Base score from severity
    score += this.getSeverityLevel(analysis.severity) * 25;
    
    // Points for matched patterns
    score += analysis.matchedPatterns.length * 10;
    
    // Points for IOCs
    score += (analysis.entities.ips.length * 5);
    score += (analysis.entities.domains.length * 3);
    score += (analysis.entities.hashes.length * 8);
    score += (analysis.entities.cves.length * 15);
    
    return Math.min(score, 100); // Cap at 100
  }

  generateKeyFindings(analysis, content) {
    const findings = [];
    
    if (analysis.entities.cves.length > 0) {
      findings.push(`Found ${analysis.entities.cves.length} CVE references: ${analysis.entities.cves.slice(0, 3).join(', ')}`);
    }
    
    if (analysis.entities.hashes.length > 0) {
      findings.push(`Identified ${analysis.entities.hashes.length} file hashes`);
    }
    
    if (analysis.entities.ips.length > 0) {
      findings.push(`Found ${analysis.entities.ips.length} IP addresses`);
    }
    
    if (analysis.matchedPatterns.length > 0) {
      const highSeverityPatterns = analysis.matchedPatterns
        .filter(p => ['high', 'critical'].includes(p.severity))
        .map(p => p.pattern);
      
      if (highSeverityPatterns.length > 0) {
        findings.push(`High-risk patterns detected: ${highSeverityPatterns.join(', ')}`);
      }
    }
    
    return findings;
  }

  generateInsights(analysisResults) {
    const insights = {
      summary: {
        totalFiles: analysisResults.length,
        highRiskFiles: 0,
        categories: new Set(),
        topPatterns: new Map(),
        riskDistribution: { low: 0, medium: 0, high: 0, critical: 0 }
      },
      trends: {
        mostTargetedIndustries: [],
        emergingThreats: [],
        activeActors: []
      },
      recommendations: []
    };

    analysisResults.forEach(({ analysis }) => {
      if (analysis && !analysis.error && !analysis.skipped) {
        // Risk distribution
        insights.summary.riskDistribution[analysis.severity]++;
        
        if (['high', 'critical'].includes(analysis.severity)) {
          insights.summary.highRiskFiles++;
        }
        
        // Categories
        analysis.categories.forEach(cat => insights.summary.categories.add(cat));
        
        // Pattern frequency
        analysis.matchedPatterns.forEach(pattern => {
          const count = insights.summary.topPatterns.get(pattern.pattern) || 0;
          insights.summary.topPatterns.set(pattern.pattern, count + 1);
        });
      }
    });

    // Convert sets and maps to arrays for JSON serialization
    insights.summary.categories = Array.from(insights.summary.categories);
    insights.summary.topPatterns = Array.from(insights.summary.topPatterns.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10);

    // Generate recommendations
    if (insights.summary.highRiskFiles > 0) {
      insights.recommendations.push('Immediate attention required for high-risk threat intelligence');
    }
    
    if (insights.summary.categories.includes('breaches')) {
      insights.recommendations.push('Monitor for potential credential exposure from recent breaches');
    }
    
    if (insights.summary.categories.includes('actors')) {
      insights.recommendations.push('Review actor profiles for targeting patterns relevant to your organization');
    }

    return insights;
  }

  async saveAnalysisResults(results) {
    try {
      const timestamp = new Date().toISOString().split('T')[0]; // YYYY-MM-DD
      const resultsPath = `data/analytics/analysis-${timestamp}.json`;
      await fs.writeJson(resultsPath, results, { spaces: 2 });
      
      // Keep only last 30 days of results
      await this.cleanupOldAnalyses();
      
    } catch (error) {
      logger.error('Error saving analysis results:', error);
    }
  }

  async cleanupOldAnalyses() {
    try {
      const analyticsDir = 'data/analytics';
      const files = await fs.readdir(analyticsDir);
      const analysisFiles = files.filter(f => f.startsWith('analysis-') && f.endsWith('.json'));
      
      const cutoffDate = new Date();
      cutoffDate.setDate(cutoffDate.getDate() - 30);
      
      for (const file of analysisFiles) {
        const match = file.match(/analysis-(\d{4}-\d{2}-\d{2})\.json/);
        if (match) {
          const fileDate = new Date(match[1]);
          if (fileDate < cutoffDate) {
            await fs.remove(path.join(analyticsDir, file));
            logger.debug(`Cleaned up old analysis file: ${file}`);
          }
        }
      }
    } catch (error) {
      logger.warn('Error during analysis cleanup:', error);
    }
  }

  async getAnalysisResults(dateRange = null) {
    try {
      const analyticsDir = 'data/analytics';
      const files = await fs.readdir(analyticsDir);
      const analysisFiles = files.filter(f => f.startsWith('analysis-') && f.endsWith('.json'));
      
      const results = [];
      
      for (const file of analysisFiles) {
        if (dateRange) {
          const match = file.match(/analysis-(\d{4}-\d{2}-\d{2})\.json/);
          if (match) {
            const fileDate = new Date(match[1]);
            if (fileDate < dateRange.start || fileDate > dateRange.end) {
              continue;
            }
          }
        }
        
        const filePath = path.join(analyticsDir, file);
        const analysis = await fs.readJson(filePath);
        results.push(analysis);
      }
      
      return results.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
    } catch (error) {
      logger.error('Error retrieving analysis results:', error);
      throw error;
    }
  }
}