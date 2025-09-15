import fs from 'fs-extra';
import path from 'path';
import csv from 'csv-parser';
import { marked } from 'marked';
import { logger } from '../utils/logger.js';

export class IngestionEngine {
  constructor(config) {
    this.config = config;
    this.processors = {
      '.md': this.processMarkdown.bind(this),
      '.json': this.processJSON.bind(this),
      '.csv': this.processCSV.bind(this)
    };
  }

  async initialize() {
    const resourcesDir = this.config.get('ingestion.resourcesDir');
    await fs.ensureDir(resourcesDir);
    await fs.ensureDir(path.join(resourcesDir, 'raw'));
    await fs.ensureDir(path.join(resourcesDir, 'processed'));
    logger.info('Ingestion engine initialized');
  }

  async processResourceDirectory() {
    const resourcesDir = this.config.get('ingestion.resourcesDir');
    const rawDir = path.join(resourcesDir, 'raw');
    
    try {
      const files = await fs.readdir(rawDir);
      const results = [];

      for (const file of files) {
        const filePath = path.join(rawDir, file);
        const ext = path.extname(file).toLowerCase();
        
        if (this.processors[ext]) {
          logger.info(`Processing file: ${file}`);
          const result = await this.processors[ext](filePath);
          results.push({ file, result });
          
          // Move to processed directory
          const processedPath = path.join(resourcesDir, 'processed', file);
          await fs.move(filePath, processedPath);
        }
      }

      logger.info(`Processed ${results.length} files`);
      return results;
    } catch (error) {
      logger.error('Error processing resource directory:', error);
      throw error;
    }
  }

  async processMarkdown(filePath) {
    const content = await fs.readFile(filePath, 'utf8');
    const html = marked(content);
    
    // Extract threat intelligence data from markdown structure
    const threatData = this.extractThreatIntelligence(content);
    
    return {
      type: 'markdown',
      originalContent: content,
      parsedHtml: html,
      threatData,
      timestamp: new Date().toISOString()
    };
  }

  async processJSON(filePath) {
    const data = await fs.readJson(filePath);
    
    // Normalize JSON data to threat intelligence format
    const normalized = this.normalizeJSONData(data);
    
    return {
      type: 'json',
      originalData: data,
      normalizedData: normalized,
      timestamp: new Date().toISOString()
    };
  }

  async processCSV(filePath) {
    return new Promise((resolve, reject) => {
      const results = [];
      
      fs.createReadStream(filePath)
        .pipe(csv())
        .on('data', (data) => results.push(data))
        .on('end', () => {
          const normalized = this.normalizeCSVData(results);
          resolve({
            type: 'csv',
            originalData: results,
            normalizedData: normalized,
            timestamp: new Date().toISOString()
          });
        })
        .on('error', reject);
    });
  }

  extractThreatIntelligence(markdown) {
    // Extract structured data from markdown
    const sections = markdown.split(/^#+\s/m);
    const threatData = {
      breaches: [],
      actors: [],
      campaigns: [],
      iocs: [],
      ttps: [],
      trends: []
    };

    sections.forEach(section => {
      const lines = section.split('\n');
      const header = lines[0]?.toLowerCase() || '';
      
      if (header.includes('breach') || header.includes('incident')) {
        threatData.breaches.push(this.parseSection(section));
      } else if (header.includes('actor') || header.includes('group')) {
        threatData.actors.push(this.parseSection(section));
      } else if (header.includes('campaign')) {
        threatData.campaigns.push(this.parseSection(section));
      } else if (header.includes('ioc') || header.includes('indicator')) {
        threatData.iocs.push(this.parseSection(section));
      } else if (header.includes('ttp') || header.includes('technique')) {
        threatData.ttps.push(this.parseSection(section));
      } else if (header.includes('trend')) {
        threatData.trends.push(this.parseSection(section));
      }
    });

    return threatData;
  }

  parseSection(section) {
    return {
      content: section,
      extracted: new Date().toISOString()
    };
  }

  normalizeJSONData(data) {
    // Implement STIX/TAXII normalization if applicable
    return {
      normalized: data,
      format: 'json',
      categories: this.categorizeData(data)
    };
  }

  normalizeCSVData(data) {
    return {
      normalized: data,
      format: 'csv',
      rowCount: data.length,
      categories: this.categorizeData(data)
    };
  }

  categorizeData(data) {
    const categories = new Set();
    
    // Simple categorization logic - can be enhanced
    const dataStr = JSON.stringify(data).toLowerCase();
    
    if (dataStr.includes('breach') || dataStr.includes('incident')) categories.add('breaches');
    if (dataStr.includes('actor') || dataStr.includes('group')) categories.add('actors');
    if (dataStr.includes('campaign')) categories.add('campaigns');
    if (dataStr.includes('ioc') || dataStr.includes('indicator')) categories.add('iocs');
    if (dataStr.includes('ttp') || dataStr.includes('technique')) categories.add('ttps');
    if (dataStr.includes('trend')) categories.add('trends');
    
    return Array.from(categories);
  }
}