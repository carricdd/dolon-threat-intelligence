#!/usr/bin/env node

import { logger } from './utils/logger.js';
import { IngestionEngine } from './ingestion/engine.js';
import { DiscoveryAgent } from './discovery/agent.js';
import { VictimTracker } from './discovery/victim-tracker.js';
import { IoCCollector } from './ioc/collector.js';
import { IoCExporter } from './ioc/exporter.js';
import { AnalyticsEngine } from './analytics/engine.js';
import { ReportGenerator } from './reporting/generator.js';
import { ConfigManager } from './config/manager.js';

class DolonThreatIntelligence {
  constructor() {
    this.config = new ConfigManager();
    this.ingestion = new IngestionEngine(this.config);
    this.discovery = new DiscoveryAgent(this.config);
    this.victimTracker = new VictimTracker(this.config);
    this.iocCollector = new IoCCollector(this.config);
    this.iocExporter = new IoCExporter(this.config);
    this.analytics = new AnalyticsEngine(this.config);
    this.reporting = new ReportGenerator(this.config);
  }

  async initialize() {
    logger.info('Initializing Dolon Threat Intelligence Platform');
    
    // Initialize components
    await this.config.load();
    await this.ingestion.initialize();
    await this.discovery.initialize();
    await this.victimTracker.initialize();
    await this.iocCollector.initialize();
    await this.iocExporter.initialize();
    await this.analytics.initialize();
    await this.reporting.initialize();

    logger.info('Dolon platform initialized successfully');
  }

  async start() {
    try {
      await this.initialize();
      
      // Start continuous processes
      this.discovery.startContinuousDiscovery();
      this.victimTracker.trackRansomwareVictims();
      this.iocCollector.collectAllFeeds();
      this.analytics.startContinuousAnalysis();
      
      logger.info('Dolon platform started');
    } catch (error) {
      logger.error('Failed to start Dolon platform:', error);
      process.exit(1);
    }
  }

  async processResources() {
    logger.info('Processing threat intelligence resources');
    await this.ingestion.processResourceDirectory();
    await this.analytics.analyzeAll();
    return await this.reporting.generateAllReports();
  }

  async generateReport(type = 'global') {
    return await this.reporting.generateReport(type);
  }

  async collectIoCs() {
    logger.info('Collecting IoCs from threat intelligence feeds');
    return await this.iocCollector.collectAllFeeds();
  }

  async exportIoCs(format = 'json', filters = {}) {
    logger.info(`Exporting IoCs for threat hunting in ${format} format`);
    const iocs = await this.iocCollector.getIoCsForHunting(filters);
    return await this.iocExporter.exportForThreatHunting(iocs, format);
  }

  async searchIoCs(query) {
    return await this.iocCollector.searchIoCs(query);
  }

  async getIoCStatistics() {
    return await this.iocCollector.getStatistics();
  }
}

// CLI handling
if (process.argv[2] === 'start') {
  const dolon = new DolonThreatIntelligence();
  dolon.start();
} else if (process.argv[2] === 'process') {
  const dolon = new DolonThreatIntelligence();
  dolon.processResources();
} else if (process.argv[2] === 'report') {
  const dolon = new DolonThreatIntelligence();
  const type = process.argv[3] || 'global';
  dolon.generateReport(type);
} else if (process.argv[2] === 'iocs') {
  const dolon = new DolonThreatIntelligence();
  const action = process.argv[3] || 'collect';
  
  if (action === 'collect') {
    dolon.collectIoCs().then(results => {
      console.log('IoC collection results:', results);
    });
  } else if (action === 'export') {
    const format = process.argv[4] || 'json';
    dolon.exportIoCs(format).then(result => {
      console.log(`Exported IoCs: ${result.path} (${result.count} IoCs)`);
    });
  } else if (action === 'stats') {
    dolon.getIoCStatistics().then(stats => {
      console.log('IoC Statistics:', JSON.stringify(stats, null, 2));
    });
  } else {
    console.log('Usage: node src/index.js iocs [collect|export [format]|stats]');
  }
} else {
  console.log('Usage: node src/index.js [start|process|report [type]|iocs [collect|export|stats]]');
}

export { DolonThreatIntelligence };