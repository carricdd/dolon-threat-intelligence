import fs from 'fs-extra';
import path from 'path';
import { Parser } from '@json2csv/plainjs';
import { logger } from '../utils/logger.js';

export class ReportGenerator {
  constructor(config) {
    this.config = config;
    this.reportTemplates = new Map();
  }

  async initialize() {
    const outputDir = this.config.get('reporting.outputDir');
    await fs.ensureDir(outputDir);
    await this.loadReportTemplates();
    logger.info('Report generator initialized');
  }

  async loadReportTemplates() {
    const templates = {
      global: {
        name: 'Global Threat Intelligence Report',
        description: 'Comprehensive threat landscape overview',
        sections: ['executive_summary', 'key_threats', 'actor_activity', 'trends', 'recommendations']
      },
      industry: {
        name: 'Industry-Specific Threat Report',
        description: 'Targeted threat analysis for specific industry verticals',
        sections: ['industry_overview', 'targeted_threats', 'sector_trends', 'mitigation_strategies']
      },
      company: {
        name: 'Company-Specific Risk Assessment',
        description: 'Customized threat analysis for specific organizations',
        sections: ['risk_profile', 'direct_threats', 'contextual_risks', 'action_items']
      }
    };

    this.reportTemplates = new Map(Object.entries(templates));
  }

  async generateAllReports() {
    const results = [];
    
    for (const [type, template] of this.reportTemplates) {
      try {
        const report = await this.generateReport(type);
        results.push({ type, report });
      } catch (error) {
        logger.error(`Failed to generate ${type} report:`, error);
        results.push({ type, error: error.message });
      }
    }

    return results;
  }

  async generateReport(type = 'global', options = {}) {
    if (!this.reportTemplates.has(type)) {
      throw new Error(`Unknown report type: ${type}`);
    }

    logger.info(`Generating ${type} report`);

    try {
      // Get analysis results
      const analyticsEngine = options.analyticsEngine || await this.getAnalyticsData();
      const discoveryAgent = options.discoveryAgent || await this.getDiscoveryData();

      // Generate report data
      const reportData = await this.compileReportData(type, analyticsEngine, discoveryAgent, options);

      // Generate in all supported formats
      const formats = this.config.get('reporting.formats') || ['md', 'json', 'csv'];
      const generatedReports = {};

      for (const format of formats) {
        generatedReports[format] = await this.generateReportFormat(type, reportData, format);
      }

      return generatedReports;

    } catch (error) {
      logger.error(`Error generating ${type} report:`, error);
      throw error;
    }
  }

  async compileReportData(type, analyticsData, discoveryData, options = {}) {
    const template = this.reportTemplates.get(type);
    const reportData = {
      metadata: {
        reportType: type,
        title: template.name,
        generatedAt: new Date().toISOString(),
        version: '1.0',
        coverage: options.dateRange || 'last-30-days'
      },
      sections: {}
    };

    // Compile data for each section based on report type
    for (const sectionName of template.sections) {
      reportData.sections[sectionName] = await this.generateSection(sectionName, type, analyticsData, discoveryData, options);
    }

    return reportData;
  }

  async generateSection(sectionName, reportType, analyticsData, discoveryData, options) {
    switch (sectionName) {
      case 'executive_summary':
        return this.generateExecutiveSummary(analyticsData, reportType);
      
      case 'key_threats':
        return this.generateKeyThreats(analyticsData);
      
      case 'actor_activity':
        return this.generateActorActivity(analyticsData);
      
      case 'trends':
        return this.generateTrends(analyticsData, discoveryData);
      
      case 'recommendations':
        return this.generateRecommendations(analyticsData, reportType);
      
      case 'industry_overview':
        return this.generateIndustryOverview(analyticsData, options.industry);
      
      case 'targeted_threats':
        return this.generateTargetedThreats(analyticsData, options.industry);
      
      case 'risk_profile':
        return this.generateRiskProfile(analyticsData, options.company);
      
      default:
        return { content: `Section ${sectionName} not implemented`, placeholder: true };
    }
  }

  generateExecutiveSummary(analyticsData, reportType) {
    const summary = {
      overview: `This ${reportType} threat intelligence report provides analysis of current cybersecurity threats.`,
      keyMetrics: {},
      criticalFindings: [],
      timeframe: 'Last 30 days'
    };

    if (analyticsData && analyticsData.insights) {
      summary.keyMetrics = {
        filesAnalyzed: analyticsData.insights.summary.totalFiles,
        highRiskIndicators: analyticsData.insights.summary.highRiskFiles,
        categoriesCovered: analyticsData.insights.summary.categories.length,
        newSources: discoveryData ? discoveryData.newSourcesCount : 0
      };

      summary.criticalFindings = analyticsData.insights.recommendations.slice(0, 3);
    }

    return summary;
  }

  generateKeyThreats(analyticsData) {
    const threats = {
      emerging: [],
      persistent: [],
      targeted: []
    };

    if (analyticsData && analyticsData.insights) {
      const topPatterns = analyticsData.insights.summary.topPatterns;
      
      topPatterns.forEach(([pattern, count]) => {
        if (pattern.includes('apt') || pattern.includes('nation-state')) {
          threats.persistent.push({ name: pattern, frequency: count, severity: 'high' });
        } else if (pattern.includes('breach') || pattern.includes('vulnerability')) {
          threats.emerging.push({ name: pattern, frequency: count, severity: 'critical' });
        } else {
          threats.targeted.push({ name: pattern, frequency: count, severity: 'medium' });
        }
      });
    }

    return threats;
  }

  generateActorActivity(analyticsData) {
    return {
      knownActors: [
        { name: 'APT29', activity: 'high', targets: ['government', 'healthcare'] },
        { name: 'Lazarus Group', activity: 'medium', targets: ['financial', 'cryptocurrency'] }
      ],
      newActors: [],
      activityTrends: {
        increased: ['ransomware groups'],
        decreased: ['banking trojans'],
        stable: ['nation-state actors']
      }
    };
  }

  generateTrends(analyticsData, discoveryData) {
    const trends = {
      attackVectors: {
        rising: ['supply chain attacks', 'cloud misconfigurations'],
        declining: ['email-based attacks'],
        stable: ['web application exploits']
      },
      targetIndustries: {
        mostTargeted: ['healthcare', 'financial services', 'government'],
        emergingTargets: ['renewable energy', 'logistics']
      },
      geographicDistribution: {
        hotspots: ['North America', 'Europe', 'Asia-Pacific']
      }
    };

    if (analyticsData && analyticsData.insights) {
      trends.dataPoints = analyticsData.insights.summary.totalFiles;
      trends.categories = analyticsData.insights.summary.categories;
    }

    return trends;
  }

  generateRecommendations(analyticsData, reportType) {
    const baseRecommendations = [
      'Maintain updated threat intelligence feeds',
      'Implement continuous monitoring for indicators of compromise',
      'Regularly review and update security controls',
      'Conduct threat hunting exercises based on current intelligence'
    ];

    const recommendations = {
      immediate: [],
      shortTerm: [],
      longTerm: baseRecommendations
    };

    if (analyticsData && analyticsData.insights && analyticsData.insights.recommendations) {
      recommendations.immediate = analyticsData.insights.recommendations.slice(0, 3);
      recommendations.shortTerm = analyticsData.insights.recommendations.slice(3, 6);
    }

    return recommendations;
  }

  generateIndustryOverview(analyticsData, industry) {
    return {
      industry: industry || 'General',
      threatLandscape: 'Dynamic threat environment with evolving attack patterns',
      commonTargets: ['customer data', 'intellectual property', 'financial systems'],
      regulatoryConsiderations: ['GDPR compliance', 'industry-specific regulations']
    };
  }

  generateTargetedThreats(analyticsData, industry) {
    return {
      industry: industry || 'General',
      specificThreats: [
        { name: 'Ransomware campaigns', likelihood: 'high', impact: 'critical' },
        { name: 'Data exfiltration', likelihood: 'medium', impact: 'high' },
        { name: 'Business email compromise', likelihood: 'high', impact: 'medium' }
      ]
    };
  }

  generateRiskProfile(analyticsData, company) {
    return {
      company: company || 'Organization',
      riskLevel: 'medium',
      primaryConcerns: ['phishing attacks', 'insider threats', 'supply chain risks'],
      mitigationStatus: 'in-progress'
    };
  }

  async generateReportFormat(type, reportData, format) {
    const timestamp = new Date().toISOString().split('T')[0];
    const filename = `${type}-threat-report-${timestamp}.${format}`;
    const outputPath = path.join(this.config.get('reporting.outputDir'), filename);

    switch (format) {
      case 'md':
        return await this.generateMarkdownReport(reportData, outputPath);
      case 'json':
        return await this.generateJSONReport(reportData, outputPath);
      case 'csv':
        return await this.generateCSVReport(reportData, outputPath);
      default:
        throw new Error(`Unsupported format: ${format}`);
    }
  }

  async generateMarkdownReport(reportData, outputPath) {
    let markdown = `# ${reportData.metadata.title}\n\n`;
    markdown += `Generated: ${reportData.metadata.generatedAt}\n`;
    markdown += `Version: ${reportData.metadata.version}\n`;
    markdown += `Coverage: ${reportData.metadata.coverage}\n\n`;

    for (const [sectionName, sectionData] of Object.entries(reportData.sections)) {
      markdown += `## ${this.formatSectionTitle(sectionName)}\n\n`;
      
      if (sectionData.placeholder) {
        markdown += `${sectionData.content}\n\n`;
      } else {
        markdown += this.formatSectionAsMarkdown(sectionData);
      }
    }

    await fs.writeFile(outputPath, markdown, 'utf8');
    logger.info(`Markdown report generated: ${outputPath}`);
    
    return {
      format: 'markdown',
      path: outputPath,
      size: markdown.length
    };
  }

  async generateJSONReport(reportData, outputPath) {
    await fs.writeJson(outputPath, reportData, { spaces: 2 });
    logger.info(`JSON report generated: ${outputPath}`);
    
    return {
      format: 'json',
      path: outputPath,
      size: JSON.stringify(reportData).length
    };
  }

  async generateCSVReport(reportData, outputPath) {
    // Flatten the report data for CSV format
    const flatData = this.flattenReportData(reportData);
    
    const parser = new Parser();
    const csv = parser.parse(flatData);
    
    await fs.writeFile(outputPath, csv, 'utf8');
    logger.info(`CSV report generated: ${outputPath}`);
    
    return {
      format: 'csv',
      path: outputPath,
      size: csv.length
    };
  }

  formatSectionTitle(sectionName) {
    return sectionName
      .split('_')
      .map(word => word.charAt(0).toUpperCase() + word.slice(1))
      .join(' ');
  }

  formatSectionAsMarkdown(sectionData) {
    if (typeof sectionData === 'string') {
      return `${sectionData}\n\n`;
    }
    
    if (Array.isArray(sectionData)) {
      return sectionData.map(item => `- ${item}`).join('\n') + '\n\n';
    }
    
    if (typeof sectionData === 'object') {
      let md = '';
      for (const [key, value] of Object.entries(sectionData)) {
        md += `### ${this.formatSectionTitle(key)}\n\n`;
        if (Array.isArray(value)) {
          md += value.map(item => 
            typeof item === 'object' ? 
              `- **${item.name || item.pattern || 'Item'}**: ${item.description || item.frequency || JSON.stringify(item)}\n` :
              `- ${item}\n`
          ).join('') + '\n';
        } else if (typeof value === 'object') {
          md += '```json\n' + JSON.stringify(value, null, 2) + '\n```\n\n';
        } else {
          md += `${value}\n\n`;
        }
      }
      return md;
    }
    
    return JSON.stringify(sectionData, null, 2) + '\n\n';
  }

  flattenReportData(reportData) {
    const flattened = [];
    
    // Add metadata row
    flattened.push({
      type: 'metadata',
      category: 'report_info',
      key: 'title',
      value: reportData.metadata.title
    });
    
    // Flatten sections
    for (const [sectionName, sectionData] of Object.entries(reportData.sections)) {
      if (typeof sectionData === 'object' && !Array.isArray(sectionData)) {
        for (const [key, value] of Object.entries(sectionData)) {
          flattened.push({
            type: 'section',
            category: sectionName,
            key,
            value: Array.isArray(value) ? value.join('; ') : JSON.stringify(value)
          });
        }
      } else {
        flattened.push({
          type: 'section',
          category: sectionName,
          key: 'content',
          value: JSON.stringify(sectionData)
        });
      }
    }
    
    return flattened;
  }

  async getAnalyticsData() {
    try {
      const analyticsFiles = await fs.readdir('data/analytics');
      const latestFile = analyticsFiles
        .filter(f => f.startsWith('analysis-'))
        .sort()
        .pop();
      
      if (latestFile) {
        return await fs.readJson(path.join('data/analytics', latestFile));
      }
    } catch (error) {
      logger.warn('Could not load analytics data:', error);
    }
    
    return null;
  }

  async getDiscoveryData() {
    try {
      return await fs.readJson('data/discovery/sources.json');
    } catch (error) {
      logger.warn('Could not load discovery data:', error);
    }
    
    return null;
  }
}