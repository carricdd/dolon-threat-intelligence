/**
 * Source Discovery Agent - Main orchestrator for threat intelligence source discovery
 * Coordinates all discovery agents and manages the discovery workflow
 */

import fs from 'fs/promises';
import path from 'path';
import winston from 'winston';
import { GitHubMiner } from './github-miner.js';
import { WebCrawler } from './web-crawler.js';
import { ApiTester } from './api-tester.js';
import { SourceQualityRater } from './source-quality-rater.js';
import { NewsMonitor } from './news-monitor.js';

class SourceDiscoveryAgent {
    constructor(config = {}) {
        this.config = {
            discoveryInterval: config.discoveryInterval || 24 * 60 * 60 * 1000, // 24 hours
            maxConcurrentDiscoveries: config.maxConcurrentDiscoveries || 5,
            outputPath: config.outputPath || path.join(process.cwd(), 'data', 'discovery'),
            minConfidenceScore: config.minConfidenceScore || 0.6,
            enableGitHubMining: config.enableGitHubMining !== false,
            enableWebCrawling: config.enableWebCrawling !== false,
            enableNewsMonitoring: config.enableNewsMonitoring !== false,
            enableApiTesting: config.enableApiTesting !== false,
            ...config
        };

        this.logger = winston.createLogger({
            level: 'info',
            format: winston.format.combine(
                winston.format.timestamp(),
                winston.format.errors({ stack: true }),
                winston.format.json()
            ),
            defaultMeta: { service: 'source-discovery-agent' },
            transports: [
                new winston.transports.File({ 
                    filename: path.join(this.config.outputPath, 'logs', 'discovery-agent.log') 
                }),
                new winston.transports.Console({
                    format: winston.format.simple()
                })
            ]
        });

        this.discoveredSources = new Map();
        this.discoveryQueue = [];
        this.isRunning = false;

        // Initialize sub-agents
        this.initializeAgents();
    }

    async initializeAgents() {
        try {
            this.githubMiner = this.config.enableGitHubMining ? 
                new GitHubMiner({ logger: this.logger }) : null;
            
            this.webCrawler = this.config.enableWebCrawling ? 
                new WebCrawler({ logger: this.logger }) : null;
            
            this.newsMonitor = this.config.enableNewsMonitoring ? 
                new NewsMonitor({ logger: this.logger }) : null;
            
            this.apiTester = this.config.enableApiTesting ? 
                new ApiTester({ logger: this.logger }) : null;
            
            this.sourceQualityRater = new SourceQualityRater({ logger: this.logger });

            // Ensure output directories exist
            await this.ensureDirectories();
            
            this.logger.info('Source Discovery Agent initialized successfully');
        } catch (error) {
            this.logger.error('Failed to initialize Source Discovery Agent', error);
            throw error;
        }
    }

    async ensureDirectories() {
        const dirs = [
            this.config.outputPath,
            path.join(this.config.outputPath, 'logs'),
            path.join(this.config.outputPath, 'sources'),
            path.join(this.config.outputPath, 'reports'),
            path.join(this.config.outputPath, 'queue')
        ];

        for (const dir of dirs) {
            await fs.mkdir(dir, { recursive: true });
        }
    }

    /**
     * Start the continuous discovery process
     */
    async startDiscovery() {
        if (this.isRunning) {
            this.logger.warn('Discovery agent is already running');
            return;
        }

        this.isRunning = true;
        this.logger.info('Starting Source Discovery Agent');

        try {
            // Load existing discovered sources
            await this.loadExistingSources();

            // Start the discovery cycle
            this.discoveryInterval = setInterval(async () => {
                try {
                    await this.runDiscoveryCycle();
                } catch (error) {
                    this.logger.error('Error in discovery cycle', error);
                }
            }, this.config.discoveryInterval);

            // Run initial discovery
            await this.runDiscoveryCycle();

        } catch (error) {
            this.logger.error('Failed to start discovery agent', error);
            this.isRunning = false;
            throw error;
        }
    }

    /**
     * Stop the discovery process
     */
    async stopDiscovery() {
        if (!this.isRunning) {
            this.logger.warn('Discovery agent is not running');
            return;
        }

        this.isRunning = false;
        
        if (this.discoveryInterval) {
            clearInterval(this.discoveryInterval);
        }

        // Save current state
        await this.saveDiscoveredSources();
        
        this.logger.info('Source Discovery Agent stopped');
    }

    /**
     * Run a complete discovery cycle across all agents
     */
    async runDiscoveryCycle() {
        this.logger.info('Starting discovery cycle');
        const startTime = Date.now();
        
        const discoveries = [];

        try {
            // Parallel discovery from all agents
            const discoveryPromises = [];

            if (this.githubMiner) {
                discoveryPromises.push(
                    this.githubMiner.discoverSources()
                        .then(sources => ({ agent: 'github', sources }))
                        .catch(error => {
                            this.logger.error('GitHub mining failed', error);
                            return { agent: 'github', sources: [], error };
                        })
                );
            }

            if (this.webCrawler) {
                discoveryPromises.push(
                    this.webCrawler.discoverSources()
                        .then(sources => ({ agent: 'webcrawler', sources }))
                        .catch(error => {
                            this.logger.error('Web crawling failed', error);
                            return { agent: 'webcrawler', sources: [], error };
                        })
                );
            }

            if (this.newsMonitor) {
                discoveryPromises.push(
                    this.newsMonitor.discoverSources()
                        .then(sources => ({ agent: 'newsmonitor', sources }))
                        .catch(error => {
                            this.logger.error('News monitoring failed', error);
                            return { agent: 'newsmonitor', sources: [], error };
                        })
                );
            }

            const results = await Promise.allSettled(discoveryPromises);
            
            // Process results from all agents
            for (const result of results) {
                if (result.status === 'fulfilled' && result.value.sources) {
                    discoveries.push(...result.value.sources.map(source => ({
                        ...source,
                        discoveryAgent: result.value.agent,
                        discoveredAt: new Date().toISOString()
                    })));
                }
            }

            this.logger.info(`Discovered ${discoveries.length} potential sources`);

            // Process and rate discovered sources
            await this.processDiscoveredSources(discoveries);

            // Test APIs for high-quality sources
            if (this.apiTester) {
                await this.testHighQualitySources();
            }

            // Generate discovery report
            await this.generateDiscoveryReport();

            const duration = Date.now() - startTime;
            this.logger.info(`Discovery cycle completed in ${duration}ms`);

        } catch (error) {
            this.logger.error('Discovery cycle failed', error);
            throw error;
        }
    }

    /**
     * Process and rate newly discovered sources
     */
    async processDiscoveredSources(newSources) {
        let processedCount = 0;
        let duplicateCount = 0;

        for (const source of newSources) {
            try {
                // Check for duplicates
                const sourceKey = this.generateSourceKey(source);
                if (this.discoveredSources.has(sourceKey)) {
                    duplicateCount++;
                    continue;
                }

                // Rate source quality
                const qualityAssessment = await this.sourceQualityRater.assessSource(source);
                
                const processedSource = {
                    ...source,
                    id: sourceKey,
                    qualityScore: qualityAssessment.score,
                    qualityReasons: qualityAssessment.reasons,
                    riskFactors: qualityAssessment.risks,
                    category: qualityAssessment.category,
                    processedAt: new Date().toISOString()
                };

                // Only store sources above minimum confidence threshold
                if (qualityAssessment.score >= this.config.minConfidenceScore) {
                    this.discoveredSources.set(sourceKey, processedSource);
                    processedCount++;
                    
                    this.logger.info(`Processed high-quality source: ${source.url} (score: ${qualityAssessment.score})`);
                } else {
                    this.logger.debug(`Rejected low-quality source: ${source.url} (score: ${qualityAssessment.score})`);
                }

            } catch (error) {
                this.logger.error(`Failed to process source: ${source.url}`, error);
            }
        }

        this.logger.info(`Processed ${processedCount} new sources, skipped ${duplicateCount} duplicates`);
        
        // Save updated sources
        await this.saveDiscoveredSources();
    }

    /**
     * Test APIs for high-quality discovered sources
     */
    async testHighQualitySources() {
        const highQualitySources = Array.from(this.discoveredSources.values())
            .filter(source => 
                source.qualityScore >= 0.8 && 
                source.category === 'api' && 
                !source.apiTested
            )
            .slice(0, this.config.maxConcurrentDiscoveries);

        if (highQualitySources.length === 0) {
            return;
        }

        this.logger.info(`Testing ${highQualitySources.length} high-quality API sources`);

        for (const source of highQualitySources) {
            try {
                const testResult = await this.apiTester.testSource(source);
                
                // Update source with test results
                this.discoveredSources.set(source.id, {
                    ...source,
                    apiTested: true,
                    apiTestResult: testResult,
                    testedAt: new Date().toISOString()
                });

                this.logger.info(`API test completed for ${source.url}: ${testResult.status}`);

            } catch (error) {
                this.logger.error(`API test failed for ${source.url}`, error);
                
                // Mark as tested to avoid retrying
                this.discoveredSources.set(source.id, {
                    ...source,
                    apiTested: true,
                    apiTestResult: { status: 'failed', error: error.message },
                    testedAt: new Date().toISOString()
                });
            }
        }
    }

    /**
     * Generate discovery report
     */
    async generateDiscoveryReport() {
        const sources = Array.from(this.discoveredSources.values());
        const now = new Date();
        
        const report = {
            generatedAt: now.toISOString(),
            totalSources: sources.length,
            statistics: {
                byAgent: this.getSourcesByAgent(sources),
                byCategory: this.getSourcesByCategory(sources),
                byQualityScore: this.getSourcesByQualityScore(sources),
                apiTested: sources.filter(s => s.apiTested).length,
                highQuality: sources.filter(s => s.qualityScore >= 0.8).length
            },
            recommendations: this.generateRecommendations(sources),
            recentDiscoveries: sources
                .filter(s => new Date(s.discoveredAt) > new Date(now - 7 * 24 * 60 * 60 * 1000))
                .sort((a, b) => new Date(b.discoveredAt) - new Date(a.discoveredAt))
                .slice(0, 20)
        };

        const reportPath = path.join(this.config.outputPath, 'reports', `discovery-report-${now.toISOString().split('T')[0]}.json`);
        await fs.writeFile(reportPath, JSON.stringify(report, null, 2));

        this.logger.info(`Discovery report generated: ${reportPath}`);
        return report;
    }

    /**
     * Generate recommendations for source integration
     */
    generateRecommendations(sources) {
        const recommendations = [];
        
        // High-quality, tested sources ready for integration
        const readyForIntegration = sources.filter(s => 
            s.qualityScore >= 0.8 && 
            s.apiTested && 
            s.apiTestResult?.status === 'success'
        );

        if (readyForIntegration.length > 0) {
            recommendations.push({
                type: 'integration',
                priority: 'high',
                message: `${readyForIntegration.length} high-quality sources are ready for integration`,
                sources: readyForIntegration.slice(0, 5).map(s => ({
                    url: s.url,
                    category: s.category,
                    qualityScore: s.qualityScore,
                    description: s.description
                }))
            });
        }

        // Sources needing manual review
        const needsReview = sources.filter(s => 
            s.qualityScore >= 0.6 && s.qualityScore < 0.8
        );

        if (needsReview.length > 0) {
            recommendations.push({
                type: 'review',
                priority: 'medium',
                message: `${needsReview.length} sources need manual quality review`,
                sources: needsReview.slice(0, 10).map(s => ({
                    url: s.url,
                    qualityScore: s.qualityScore,
                    risks: s.riskFactors
                }))
            });
        }

        return recommendations;
    }

    /**
     * Utility methods
     */
    generateSourceKey(source) {
        const url = new URL(source.url);
        return `${url.hostname}${url.pathname}`.replace(/[^a-z0-9]/gi, '_');
    }

    getSourcesByAgent(sources) {
        const byAgent = {};
        for (const source of sources) {
            byAgent[source.discoveryAgent] = (byAgent[source.discoveryAgent] || 0) + 1;
        }
        return byAgent;
    }

    getSourcesByCategory(sources) {
        const byCategory = {};
        for (const source of sources) {
            byCategory[source.category] = (byCategory[source.category] || 0) + 1;
        }
        return byCategory;
    }

    getSourcesByQualityScore(sources) {
        const ranges = {
            'high (0.8+)': 0,
            'medium (0.6-0.8)': 0,
            'low (<0.6)': 0
        };

        for (const source of sources) {
            if (source.qualityScore >= 0.8) ranges['high (0.8+)']++;
            else if (source.qualityScore >= 0.6) ranges['medium (0.6-0.8)']++;
            else ranges['low (<0.6)']++;
        }

        return ranges;
    }

    async loadExistingSources() {
        try {
            const sourcesPath = path.join(this.config.outputPath, 'sources', 'discovered-sources.json');
            const data = await fs.readFile(sourcesPath, 'utf-8');
            const sources = JSON.parse(data);
            
            for (const source of sources) {
                this.discoveredSources.set(source.id, source);
            }
            
            this.logger.info(`Loaded ${sources.length} existing discovered sources`);
        } catch (error) {
            if (error.code !== 'ENOENT') {
                this.logger.error('Failed to load existing sources', error);
            }
        }
    }

    async saveDiscoveredSources() {
        try {
            const sources = Array.from(this.discoveredSources.values());
            const sourcesPath = path.join(this.config.outputPath, 'sources', 'discovered-sources.json');
            await fs.writeFile(sourcesPath, JSON.stringify(sources, null, 2));
            
            this.logger.debug(`Saved ${sources.length} discovered sources`);
        } catch (error) {
            this.logger.error('Failed to save discovered sources', error);
        }
    }

    /**
     * Public API methods
     */
    async getDiscoveredSources(filters = {}) {
        let sources = Array.from(this.discoveredSources.values());

        if (filters.category) {
            sources = sources.filter(s => s.category === filters.category);
        }

        if (filters.minQualityScore) {
            sources = sources.filter(s => s.qualityScore >= filters.minQualityScore);
        }

        if (filters.agent) {
            sources = sources.filter(s => s.discoveryAgent === filters.agent);
        }

        return sources.sort((a, b) => b.qualityScore - a.qualityScore);
    }

    async getSourceById(id) {
        return this.discoveredSources.get(id);
    }

    async getStatistics() {
        const sources = Array.from(this.discoveredSources.values());
        return {
            totalSources: sources.length,
            byAgent: this.getSourcesByAgent(sources),
            byCategory: this.getSourcesByCategory(sources),
            byQualityScore: this.getSourcesByQualityScore(sources),
            recentDiscoveries: sources.filter(s => 
                new Date(s.discoveredAt) > new Date(Date.now() - 24 * 60 * 60 * 1000)
            ).length
        };
    }
}

export { SourceDiscoveryAgent };