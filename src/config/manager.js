import fs from 'fs-extra';
import path from 'path';
import { logger } from '../utils/logger.js';

export class ConfigManager {
  constructor() {
    this.config = {};
    this.configPath = 'config/dolon.json';
  }

  async load() {
    try {
      if (await fs.pathExists(this.configPath)) {
        this.config = await fs.readJson(this.configPath);
      } else {
        await this.createDefaultConfig();
      }
      logger.info('Configuration loaded');
    } catch (error) {
      logger.error('Failed to load configuration:', error);
      throw error;
    }
  }

  async createDefaultConfig() {
    const defaultConfig = {
      ingestion: {
        resourcesDir: 'resources',
        supportedFormats: ['md', 'json', 'csv'],
        scanInterval: 3600000 // 1 hour in ms
      },
      discovery: {
        enabled: true,
        sources: [
          'https://feeds.feedburner.com/eset/blog',
          'https://www.us-cert.gov/ncas/current-activity.xml'
        ],
        scanInterval: 7200000 // 2 hours in ms
      },
      analytics: {
        categories: ['breaches', 'actors', 'campaigns', 'iocs', 'ttps', 'trends'],
        riskScoring: true,
        aiAnalysis: true
      },
      reporting: {
        outputDir: 'output/reports',
        formats: ['md', 'json', 'csv'],
        tiers: ['global', 'industry', 'company']
      },
      logging: {
        level: 'info',
        maxFiles: 10,
        maxSize: '10m'
      }
    };

    await fs.ensureDir(path.dirname(this.configPath));
    await fs.writeJson(this.configPath, defaultConfig, { spaces: 2 });
    this.config = defaultConfig;
    logger.info('Default configuration created');
  }

  get(key) {
    return key.split('.').reduce((obj, k) => obj?.[k], this.config);
  }

  async update(key, value) {
    const keys = key.split('.');
    const lastKey = keys.pop();
    const target = keys.reduce((obj, k) => obj[k] = obj[k] || {}, this.config);
    target[lastKey] = value;
    
    await fs.writeJson(this.configPath, this.config, { spaces: 2 });
    logger.info(`Configuration updated: ${key}`);
  }
}