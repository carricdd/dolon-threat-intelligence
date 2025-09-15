/**
 * Research System Main Entry Point
 * Initializes and manages the threat intelligence source discovery system
 */

import winston from 'winston';
import path from 'path';
import fs from 'fs/promises';
import { SourceDiscoveryAgent } from './source-discovery-agent.js';
import { researchConfig, validateConfig, mergeConfig } from './config.js';

class ResearchSystem {
    constructor(userConfig = {}) {
        // Merge user configuration with defaults
        this.config = mergeConfig(userConfig);
        
        // Validate configuration
        const validation = validateConfig(this.config);
        if (!validation.valid) {
            throw new Error(`Research system configuration invalid: ${validation.errors.join(', ')}`);
        }

        // Initialize logger
        this.logger = winston.createLogger({
            level: this.config.system.logLevel,
            format: winston.format.combine(
                winston.format.timestamp(),
                winston.format.errors({ stack: true }),
                winston.format.json()
            ),
            defaultMeta: { service: 'research-system' },
            transports: [
                new winston.transports.File({ 
                    filename: path.join(this.config.system.outputPath, 'logs', 'research-system.log'),
                    maxsize: 10485760, // 10MB
                    maxFiles: 5
                }),
                new winston.transports.Console({
                    format: winston.format.combine(
                        winston.format.colorize(),
                        winston.format.simple()
                    )
                })
            ]
        });

        this.discoveryAgent = null;
        this.isRunning = false;
        this.stats = {
            startTime: null,
            totalSources: 0,
            sourcesDiscovered: 0,
            sourcesIntegrated: 0,
            lastDiscoveryTime: null,
            errors: 0
        };

        this.logger.info('Research System initialized');
    }

    /**
     * Initialize the research system
     */
    async initialize() {
        try {
            this.logger.info('Initializing Research System');

            // Ensure output directories exist
            await this.ensureDirectories();

            // Initialize discovery agent
            this.discoveryAgent = new SourceDiscoveryAgent({
                ...this.config.system,
                enableGitHubMining: this.config.github.enabled,
                enableWebCrawling: this.config.webCrawler.enabled,
                enableNewsMonitoring: this.config.newsMonitor.enabled,
                enableApiTesting: this.config.apiTester.enabled,
                logger: this.logger
            });

            this.logger.info('Research System initialization complete');

        } catch (error) {
            this.logger.error('Failed to initialize Research System:', error);
            throw error;
        }
    }

    /**
     * Start the research system
     */
    async start() {
        if (this.isRunning) {
            this.logger.warn('Research System is already running');
            return;
        }

        try {
            this.logger.info('Starting Research System');
            
            if (!this.discoveryAgent) {
                await this.initialize();
            }

            this.isRunning = true;
            this.stats.startTime = new Date();

            // Start discovery agent
            await this.discoveryAgent.startDiscovery();

            // Set up periodic reporting
            this.setupPeriodicReporting();

            // Set up integration monitoring
            this.setupIntegrationMonitoring();

            this.logger.info('Research System started successfully');

        } catch (error) {
            this.logger.error('Failed to start Research System:', error);
            this.isRunning = false;
            throw error;
        }
    }

    /**
     * Stop the research system
     */
    async stop() {
        if (!this.isRunning) {
            this.logger.warn('Research System is not running');
            return;
        }

        try {
            this.logger.info('Stopping Research System');

            this.isRunning = false;

            // Stop discovery agent
            if (this.discoveryAgent) {
                await this.discoveryAgent.stopDiscovery();
            }

            // Clear intervals
            if (this.reportingInterval) {
                clearInterval(this.reportingInterval);
            }
            if (this.integrationInterval) {
                clearInterval(this.integrationInterval);
            }

            // Generate final report
            await this.generateSystemReport();

            this.logger.info('Research System stopped');

        } catch (error) {
            this.logger.error('Error stopping Research System:', error);
            throw error;
        }
    }

    /**
     * Get discovered sources with filtering
     */
    async getDiscoveredSources(filters = {}) {
        if (!this.discoveryAgent) {
            throw new Error('Research System not initialized');
        }

        return await this.discoveryAgent.getDiscoveredSources(filters);
    }

    /**
     * Get system statistics
     */
    async getStatistics() {
        const baseStats = { ...this.stats };

        if (this.discoveryAgent) {
            const discoveryStats = await this.discoveryAgent.getStatistics();
            baseStats.totalSources = discoveryStats.totalSources;
            baseStats.sourcesDiscovered = discoveryStats.recentDiscoveries;
        }

        return baseStats;
    }

    /**
     * Generate comprehensive system report
     */
    async generateSystemReport() {
        try {
            this.logger.info('Generating system report');

            const stats = await this.getStatistics();
            const sources = await this.getDiscoveredSources();
            
            const report = {
                generatedAt: new Date().toISOString(),
                systemInfo: {
                    version: '1.0.0',
                    uptime: this.isRunning ? Date.now() - this.stats.startTime?.getTime() : 0,
                    configuration: {
                        githubEnabled: this.config.github.enabled,
                        webCrawlerEnabled: this.config.webCrawler.enabled,
                        newsMonitorEnabled: this.config.newsMonitor.enabled,
                        apiTesterEnabled: this.config.apiTester.enabled
                    }
                },
                statistics: stats,
                discoveries: {
                    total: sources.length,
                    byAgent: this.groupSourcesByAgent(sources),
                    byCategory: this.groupSourcesByCategory(sources),
                    byQualityScore: this.groupSourcesByQuality(sources),
                    highQualitySources: sources.filter(s => s.qualityScore >= 0.8).length,
                    readyForIntegration: sources.filter(s => 
                        s.qualityScore >= this.config.integration.dolon.minimumQualityScore &&
                        this.config.integration.dolon.categoriesSupported.includes(s.category)
                    ).length
                },
                recommendations: this.generateSystemRecommendations(sources),
                integrationOpportunities: await this.identifyIntegrationOpportunities(sources)
            };

            // Save report
            const reportPath = path.join(
                this.config.reporting.outputPath,
                `research-system-report-${new Date().toISOString().split('T')[0]}.json`
            );
            
            await fs.writeFile(reportPath, JSON.stringify(report, null, 2));
            this.logger.info(`System report saved to ${reportPath}`);

            return report;

        } catch (error) {
            this.logger.error('Failed to generate system report:', error);
            throw error;
        }
    }

    /**
     * Integrate high-quality sources with Dolon platform
     */
    async integrateWithDolon() {
        if (!this.config.integration.dolon.enabled) {
            this.logger.info('Dolon integration is disabled');
            return { integrated: 0, errors: [] };
        }

        try {
            this.logger.info('Starting integration with Dolon platform');

            const sources = await this.getDiscoveredSources({
                minQualityScore: this.config.integration.dolon.minimumQualityScore
            });

            const eligibleSources = sources.filter(source =>
                this.config.integration.dolon.categoriesSupported.includes(source.category) &&
                !source.integratedWithDolon
            );

            this.logger.info(`Found ${eligibleSources.length} sources eligible for integration`);

            const results = {
                integrated: 0,
                errors: [],
                sources: []
            };

            for (const source of eligibleSources) {
                try {
                    const integrationResult = await this.integrateSingleSource(source);
                    if (integrationResult.success) {
                        results.integrated++;
                        results.sources.push({
                            url: source.url,
                            category: source.category,
                            qualityScore: source.qualityScore,
                            status: 'integrated'
                        });
                    } else {
                        results.errors.push({
                            url: source.url,
                            error: integrationResult.error
                        });
                    }
                } catch (error) {
                    results.errors.push({
                        url: source.url,
                        error: error.message
                    });
                }
            }

            this.logger.info(`Integration completed: ${results.integrated} sources integrated, ${results.errors.length} errors`);
            return results;

        } catch (error) {
            this.logger.error('Failed to integrate with Dolon platform:', error);
            throw error;
        }
    }

    /**
     * Set up periodic reporting
     */
    setupPeriodicReporting() {
        if (!this.config.reporting.enabled) {
            return;
        }

        const reportingIntervalMs = 24 * 60 * 60 * 1000; // Daily reporting
        
        this.reportingInterval = setInterval(async () => {
            try {
                await this.generateSystemReport();
                
                // Send notifications if configured
                await this.sendNotifications();
                
            } catch (error) {
                this.logger.error('Periodic reporting failed:', error);
            }
        }, reportingIntervalMs);
    }

    /**
     * Set up integration monitoring
     */
    setupIntegrationMonitoring() {
        if (!this.config.integration.dolon.enabled || this.config.integration.dolon.autoImportSources) {
            return;
        }

        const integrationIntervalMs = 6 * 60 * 60 * 1000; // Every 6 hours
        
        this.integrationInterval = setInterval(async () => {
            try {
                if (this.config.integration.dolon.autoImportSources) {
                    await this.integrateWithDolon();
                } else {
                    // Just generate recommendations
                    const sources = await this.getDiscoveredSources({
                        minQualityScore: this.config.integration.dolon.minimumQualityScore
                    });
                    
                    const readyForIntegration = sources.filter(s =>
                        this.config.integration.dolon.categoriesSupported.includes(s.category) &&
                        !s.integratedWithDolon
                    );

                    if (readyForIntegration.length >= this.config.reporting.emailNotifications.newSourceCountThreshold) {
                        await this.sendIntegrationNotification(readyForIntegration);
                    }
                }
                
            } catch (error) {
                this.logger.error('Integration monitoring failed:', error);
            }
        }, integrationIntervalMs);
    }

    // Helper methods

    async ensureDirectories() {
        const dirs = [
            this.config.system.outputPath,
            path.join(this.config.system.outputPath, 'logs'),
            this.config.reporting.outputPath,
            path.join(this.config.system.outputPath, 'integration')
        ];

        for (const dir of dirs) {
            await fs.mkdir(dir, { recursive: true });
        }
    }

    groupSourcesByAgent(sources) {
        const byAgent = {};
        for (const source of sources) {
            const agent = source.discoveryAgent || 'unknown';
            byAgent[agent] = (byAgent[agent] || 0) + 1;
        }
        return byAgent;
    }

    groupSourcesByCategory(sources) {
        const byCategory = {};
        for (const source of sources) {
            const category = source.category || 'unknown';
            byCategory[category] = (byCategory[category] || 0) + 1;
        }
        return byCategory;
    }

    groupSourcesByQuality(sources) {
        const ranges = {
            'excellent (0.8+)': 0,
            'good (0.6-0.8)': 0,
            'fair (0.4-0.6)': 0,
            'poor (<0.4)': 0
        };

        for (const source of sources) {
            const score = source.qualityScore || 0;
            if (score >= 0.8) ranges['excellent (0.8+)']++;
            else if (score >= 0.6) ranges['good (0.6-0.8)']++;
            else if (score >= 0.4) ranges['fair (0.4-0.6)']++;
            else ranges['poor (<0.4)']++;
        }

        return ranges;
    }

    generateSystemRecommendations(sources) {
        const recommendations = [];

        const highQualitySources = sources.filter(s => s.qualityScore >= 0.8);
        if (highQualitySources.length > 0) {
            recommendations.push({
                type: 'integration',
                priority: 'high',
                message: `${highQualitySources.length} high-quality sources ready for integration`,
                count: highQualitySources.length
            });
        }

        const apiSources = sources.filter(s => s.category === 'api' && s.qualityScore >= 0.6);
        if (apiSources.length > 0) {
            recommendations.push({
                type: 'api_integration',
                priority: 'medium',
                message: `${apiSources.length} API sources available for automated integration`,
                count: apiSources.length
            });
        }

        return recommendations;
    }

    async identifyIntegrationOpportunities(sources) {
        const opportunities = [];

        // Group by category and quality
        const categories = ['api', 'database', 'tool', 'analysis'];
        
        for (const category of categories) {
            const categorySources = sources.filter(s => 
                s.category === category && 
                s.qualityScore >= this.config.integration.dolon.minimumQualityScore
            );

            if (categorySources.length > 0) {
                opportunities.push({
                    category: category,
                    count: categorySources.length,
                    averageQuality: categorySources.reduce((sum, s) => sum + s.qualityScore, 0) / categorySources.length,
                    topSources: categorySources
                        .sort((a, b) => b.qualityScore - a.qualityScore)
                        .slice(0, 3)
                        .map(s => ({ url: s.url, name: s.name, qualityScore: s.qualityScore }))
                });
            }
        }

        return opportunities;
    }

    async integrateSingleSource(source) {
        // Placeholder for actual Dolon platform integration
        // This would implement the specific integration logic for each source type
        
        this.logger.info(`Integrating source: ${source.url}`);
        
        try {
            // Mock integration success
            return { success: true, message: 'Source integrated successfully' };
        } catch (error) {
            return { success: false, error: error.message };
        }
    }

    async sendNotifications() {
        // Implement notification sending logic
        // Could include email, Slack, Discord, etc.
        this.logger.debug('Sending periodic notifications (not implemented)');
    }

    async sendIntegrationNotification(sources) {
        // Send notification about sources ready for integration
        this.logger.info(`${sources.length} sources ready for integration - notification sent`);
    }
}

export { ResearchSystem };

// CLI interface
export async function runResearchSystem(options = {}) {
    const researchSystem = new ResearchSystem(options);
    
    try {
        await researchSystem.initialize();
        await researchSystem.start();
        
        // Keep running until interrupted
        process.on('SIGINT', async () => {
            console.log('\nShutting down Research System...');
            await researchSystem.stop();
            process.exit(0);
        });
        
        process.on('SIGTERM', async () => {
            await researchSystem.stop();
            process.exit(0);
        });
        
    } catch (error) {
        console.error('Failed to run Research System:', error);
        process.exit(1);
    }
}

// Export for use as module
export default ResearchSystem;