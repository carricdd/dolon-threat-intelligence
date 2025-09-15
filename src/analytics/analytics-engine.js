import fs from 'fs-extra';
import { logger } from '../utils/logger.js';

export class AnalyticsEngine {
  constructor(config) {
    this.config = config;
    this.patterns = new Map();
  }

  async initialize() {
    await fs.ensureDir('data/analytics');
    await this.loadPatterns();
    logger.info('Analytics engine initialized');
  }

  async loadPatterns() {
    try {
      const patternsPath = 'data/analytics/patterns.json';
      if (await fs.pathExists(patternsPath)) {
        const patterns = await fs.readJson(patternsPath);
        this.patterns = new Map(Object.entries(patterns));
      }
    } catch (error) {
      logger.warn('Could not load analytics patterns:', error);
    }
  }

  analyzeVictims(victims) {
    const analysis = {
      total: victims.length,
      byIndustry: this.groupBy(victims, 'industry'),
      byCountry: this.groupBy(victims, 'country'),
      byThreatGroup: this.groupBy(victims, 'threatGroup'),
      trends: this.analyzeTrends(victims)
    };

    return analysis;
  }

  groupBy(array, key) {
    return array.reduce((result, item) => {
      const groupKey = item[key] || 'unknown';
      result[groupKey] = (result[groupKey] || 0) + 1;
      return result;
    }, {});
  }

  analyzeTrends(victims) {
    // Simple trend analysis - could be enhanced with more sophisticated algorithms
    const last30Days = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
    const recentVictims = victims.filter(v => 
      new Date(v.discoveredDate) > last30Days
    );

    return {
      totalRecent: recentVictims.length,
      averagePerDay: Math.round(recentVictims.length / 30),
      topThreatGroups: this.getTopItems(this.groupBy(recentVictims, 'threatGroup'), 5)
    };
  }

  getTopItems(object, limit = 10) {
    return Object.entries(object)
      .sort(([,a], [,b]) => b - a)
      .slice(0, limit)
      .map(([key, value]) => ({ name: key, count: value }));
  }
}