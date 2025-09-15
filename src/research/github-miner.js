/**
 * GitHub Mining Agent - Discovers threat intelligence sources from GitHub repositories
 * Searches for threat intel tools, breach databases, vulnerability trackers, and IoC feeds
 */

import axios from 'axios';
import winston from 'winston';

class GitHubMiner {
    constructor(config = {}) {
        this.config = {
            apiToken: process.env.GITHUB_TOKEN || config.apiToken,
            searchLimit: config.searchLimit || 100,
            rateLimit: config.rateLimit || 5000, // milliseconds between requests
            maxPages: config.maxPages || 10,
            ...config
        };

        this.logger = config.logger || winston.createLogger({
            level: 'info',
            format: winston.format.simple()
        });

        this.baseUrl = 'https://api.github.com';
        this.headers = {
            'Accept': 'application/vnd.github.v3+json',
            'User-Agent': 'Dolon-Threat-Intelligence-Research-Agent'
        };

        if (this.config.apiToken) {
            this.headers.Authorization = `token ${this.config.apiToken}`;
        }

        // Threat intelligence search patterns
        this.searchPatterns = {
            tools: [
                'threat intelligence platform',
                'threat hunting tool',
                'cybersecurity intelligence',
                'malware analysis tool',
                'ioc extractor',
                'threat feed',
                'security intelligence',
                'cyber threat',
                'threat detection',
                'incident response tool'
            ],
            feeds: [
                'threat feed',
                'ioc feed',
                'malware feed',
                'blocklist',
                'blacklist',
                'threat indicators',
                'cybersecurity feed',
                'security feed',
                'threat data',
                'threat intelligence api'
            ],
            databases: [
                'breach database',
                'vulnerability database',
                'exploit database',
                'malware database',
                'threat actor database',
                'ransomware database',
                'phishing database',
                'botnet database',
                'cybercrime database'
            ]
        };

        // File patterns that indicate threat intelligence sources
        this.filePatterns = [
            'iocs.json',
            'threats.json',
            'malware.json',
            'indicators.json',
            'feeds.json',
            'blacklist.txt',
            'blocklist.txt',
            'threat-feed',
            'ioc-feed',
            'malware-feed'
        ];
    }

    async discoverSources() {
        this.logger.info('Starting GitHub threat intelligence source discovery');
        const discoveredSources = [];

        try {
            // Search repositories
            const repositories = await this.searchRepositories();
            this.logger.info(`Found ${repositories.length} potential repositories`);

            // Analyze repositories for threat intelligence content
            for (const repo of repositories) {
                try {
                    const sources = await this.analyzeRepository(repo);
                    discoveredSources.push(...sources);
                    
                    // Rate limiting
                    await this.sleep(this.config.rateLimit);
                } catch (error) {
                    this.logger.error(`Failed to analyze repository ${repo.full_name}:`, error);
                }
            }

            // Search for specific threat intelligence files
            const fileSources = await this.searchThreatIntelFiles();
            discoveredSources.push(...fileSources);

            this.logger.info(`Discovered ${discoveredSources.length} total sources from GitHub`);
            return discoveredSources;

        } catch (error) {
            this.logger.error('GitHub mining failed:', error);
            throw error;
        }
    }

    async searchRepositories() {
        const repositories = [];
        
        for (const [category, patterns] of Object.entries(this.searchPatterns)) {
            for (const pattern of patterns) {
                try {
                    const repos = await this.searchReposByQuery(pattern, category);
                    repositories.push(...repos);
                } catch (error) {
                    this.logger.error(`Failed to search for pattern "${pattern}":`, error);
                }
            }
        }

        // Remove duplicates
        const uniqueRepos = this.removeDuplicateRepos(repositories);
        return uniqueRepos.slice(0, this.config.searchLimit);
    }

    async searchReposByQuery(query, category) {
        const repositories = [];
        let page = 1;

        while (page <= this.config.maxPages) {
            try {
                const response = await axios.get(`${this.baseUrl}/search/repositories`, {
                    headers: this.headers,
                    params: {
                        q: `${query} language:javascript OR language:python OR language:go`,
                        sort: 'stars',
                        order: 'desc',
                        per_page: 30,
                        page: page
                    }
                });

                if (response.data.items.length === 0) {
                    break;
                }

                for (const repo of response.data.items) {
                    repositories.push({
                        ...repo,
                        search_category: category,
                        search_query: query
                    });
                }

                page++;
                await this.sleep(this.config.rateLimit);

            } catch (error) {
                if (error.response?.status === 403) {
                    this.logger.warn('GitHub API rate limit reached, waiting...');
                    await this.sleep(60000); // Wait 1 minute
                    continue;
                }
                throw error;
            }
        }

        return repositories;
    }

    async analyzeRepository(repo) {
        const sources = [];

        try {
            // Get repository details
            const repoDetails = await this.getRepositoryDetails(repo.full_name);
            
            // Analyze README and description
            const readmeContent = await this.getReadmeContent(repo.full_name);
            
            // Get repository contents to look for threat intelligence files
            const contents = await this.getRepositoryContents(repo.full_name);

            // Extract potential threat intelligence sources
            const extractedSources = this.extractSourcesFromRepo({
                ...repoDetails,
                readme: readmeContent,
                contents: contents,
                search_category: repo.search_category
            });

            sources.push(...extractedSources);

        } catch (error) {
            this.logger.debug(`Failed to analyze repository ${repo.full_name}:`, error.message);
        }

        return sources;
    }

    async getRepositoryDetails(fullName) {
        try {
            const response = await axios.get(`${this.baseUrl}/repos/${fullName}`, {
                headers: this.headers
            });
            return response.data;
        } catch (error) {
            throw new Error(`Failed to get repository details: ${error.message}`);
        }
    }

    async getReadmeContent(fullName) {
        try {
            const response = await axios.get(`${this.baseUrl}/repos/${fullName}/readme`, {
                headers: this.headers
            });
            
            // Decode base64 content
            const content = Buffer.from(response.data.content, 'base64').toString('utf-8');
            return content;
        } catch (error) {
            return null; // README might not exist
        }
    }

    async getRepositoryContents(fullName, path = '') {
        try {
            const response = await axios.get(`${this.baseUrl}/repos/${fullName}/contents/${path}`, {
                headers: this.headers
            });
            return response.data;
        } catch (error) {
            return []; // Contents might not be accessible
        }
    }

    extractSourcesFromRepo(repoData) {
        const sources = [];

        // Repository itself as a source
        if (this.isValidThreatIntelRepo(repoData)) {
            sources.push({
                url: repoData.html_url,
                name: repoData.name,
                description: repoData.description,
                type: 'repository',
                category: this.categorizeRepository(repoData),
                sourceType: 'github_repository',
                metadata: {
                    stars: repoData.stargazers_count,
                    forks: repoData.forks_count,
                    language: repoData.language,
                    lastUpdated: repoData.updated_at,
                    topics: repoData.topics || [],
                    searchCategory: repoData.search_category
                },
                confidence: this.calculateRepoConfidence(repoData)
            });
        }

        // Extract URLs from README content
        if (repoData.readme) {
            const readmeSources = this.extractUrlsFromText(repoData.readme, {
                context: 'README',
                repository: repoData.full_name
            });
            sources.push(...readmeSources);
        }

        // Check for threat intelligence data files
        if (repoData.contents) {
            const dataSources = this.extractDataFileSources(repoData.contents, repoData);
            sources.push(...dataSources);
        }

        return sources;
    }

    isValidThreatIntelRepo(repo) {
        const keywords = [
            'threat', 'intelligence', 'ioc', 'malware', 'cybersecurity',
            'security', 'breach', 'vulnerability', 'exploit', 'ransomware',
            'phishing', 'botnet', 'indicators', 'hunting', 'detection'
        ];

        const text = `${repo.name} ${repo.description || ''}`.toLowerCase();
        const keywordMatches = keywords.filter(keyword => text.includes(keyword)).length;

        return keywordMatches >= 2 || repo.search_category;
    }

    categorizeRepository(repo) {
        const description = (repo.description || '').toLowerCase();
        const name = repo.name.toLowerCase();
        const text = `${name} ${description}`;

        if (text.match(/(api|feed|stream|data)/)) return 'api';
        if (text.match(/(tool|framework|platform|scanner)/)) return 'tool';
        if (text.match(/(database|list|collection|repository)/)) return 'database';
        if (text.match(/(analysis|research|report)/)) return 'analysis';
        
        return repo.search_category || 'unknown';
    }

    calculateRepoConfidence(repo) {
        let confidence = 0.3; // Base confidence

        // Star count factor
        if (repo.stargazers_count > 100) confidence += 0.2;
        if (repo.stargazers_count > 500) confidence += 0.1;
        if (repo.stargazers_count > 1000) confidence += 0.1;

        // Recent activity
        const lastUpdate = new Date(repo.updated_at);
        const monthsOld = (Date.now() - lastUpdate.getTime()) / (1000 * 60 * 60 * 24 * 30);
        if (monthsOld < 6) confidence += 0.2;
        else if (monthsOld < 12) confidence += 0.1;

        // Has good description
        if (repo.description && repo.description.length > 50) confidence += 0.1;

        // Has topics/tags
        if (repo.topics && repo.topics.length > 0) confidence += 0.1;

        return Math.min(confidence, 1.0);
    }

    extractUrlsFromText(text, context = {}) {
        const sources = [];
        const urlRegex = /https?:\/\/(www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b([-a-zA-Z0-9()@:%_\+.~#?&//=]*)/g;
        
        let match;
        while ((match = urlRegex.exec(text)) !== null) {
            const url = match[0];
            
            // Filter out common non-threat-intel URLs
            if (this.shouldIncludeUrl(url)) {
                sources.push({
                    url: url,
                    name: this.extractNameFromUrl(url),
                    description: `Found in ${context.context || 'text'}`,
                    type: 'external_url',
                    category: this.categorizeUrl(url),
                    sourceType: 'extracted_url',
                    metadata: {
                        foundIn: context.context,
                        repository: context.repository,
                        extractedAt: new Date().toISOString()
                    },
                    confidence: this.calculateUrlConfidence(url)
                });
            }
        }

        return sources;
    }

    shouldIncludeUrl(url) {
        const excludePatterns = [
            'github.com',
            'twitter.com',
            'linkedin.com',
            'facebook.com',
            'youtube.com',
            'google.com',
            'stackoverflow.com',
            'wikipedia.org',
            'docs.python.org',
            'nodejs.org'
        ];

        const includePatterns = [
            'abuse',
            'threat',
            'malware',
            'ioc',
            'cybersecurity',
            'security',
            'breach',
            'vulnerability',
            'exploit',
            'feed',
            'api',
            'intel'
        ];

        const urlLower = url.toLowerCase();
        
        // Exclude common non-threat-intel sites
        if (excludePatterns.some(pattern => urlLower.includes(pattern))) {
            return false;
        }

        // Include URLs with threat intel keywords
        return includePatterns.some(pattern => urlLower.includes(pattern));
    }

    categorizeUrl(url) {
        const urlLower = url.toLowerCase();
        
        if (urlLower.includes('api') || urlLower.includes('feed')) return 'api';
        if (urlLower.includes('tool') || urlLower.includes('scanner')) return 'tool';
        if (urlLower.includes('database') || urlLower.includes('list')) return 'database';
        if (urlLower.includes('report') || urlLower.includes('analysis')) return 'analysis';
        
        return 'unknown';
    }

    extractNameFromUrl(url) {
        try {
            const parsedUrl = new URL(url);
            return parsedUrl.hostname.replace('www.', '');
        } catch {
            return url;
        }
    }

    calculateUrlConfidence(url) {
        let confidence = 0.4; // Base confidence for extracted URLs
        
        const urlLower = url.toLowerCase();
        
        // High confidence indicators
        if (urlLower.includes('api')) confidence += 0.2;
        if (urlLower.includes('feed')) confidence += 0.2;
        if (urlLower.includes('threat') || urlLower.includes('malware')) confidence += 0.1;
        
        // Domain reputation (simplified)
        if (urlLower.includes('.gov') || urlLower.includes('.edu')) confidence += 0.2;
        if (urlLower.includes('abuse.ch')) confidence += 0.3;
        
        return Math.min(confidence, 1.0);
    }

    extractDataFileSources(contents, repoData) {
        const sources = [];
        
        for (const item of contents) {
            if (item.type === 'file' && this.isThreatIntelFile(item.name)) {
                sources.push({
                    url: item.download_url,
                    name: item.name,
                    description: `Threat intelligence data file from ${repoData.full_name}`,
                    type: 'data_file',
                    category: 'database',
                    sourceType: 'github_file',
                    metadata: {
                        repository: repoData.full_name,
                        path: item.path,
                        size: item.size,
                        sha: item.sha
                    },
                    confidence: 0.7
                });
            }
        }
        
        return sources;
    }

    isThreatIntelFile(filename) {
        const threatIntelPatterns = [
            /ioc.*\.(json|txt|csv|xml)$/i,
            /threat.*\.(json|txt|csv|xml)$/i,
            /malware.*\.(json|txt|csv|xml)$/i,
            /indicators?\.(json|txt|csv|xml)$/i,
            /feed.*\.(json|txt|csv|xml)$/i,
            /blocklist\.(json|txt|csv)$/i,
            /blacklist\.(json|txt|csv)$/i,
            /c2.*\.(json|txt|csv)$/i,
            /domains?\.(json|txt|csv)$/i,
            /ips?\.(json|txt|csv)$/i,
            /urls?\.(json|txt|csv)$/i,
            /hashes?\.(json|txt|csv)$/i
        ];

        return threatIntelPatterns.some(pattern => pattern.test(filename));
    }

    async searchThreatIntelFiles() {
        const sources = [];
        
        for (const pattern of this.filePatterns) {
            try {
                const response = await axios.get(`${this.baseUrl}/search/code`, {
                    headers: this.headers,
                    params: {
                        q: `filename:${pattern}`,
                        per_page: 30
                    }
                });

                for (const item of response.data.items || []) {
                    sources.push({
                        url: item.html_url,
                        name: item.name,
                        description: `Threat intelligence file: ${item.path}`,
                        type: 'data_file',
                        category: 'database',
                        sourceType: 'github_code_search',
                        metadata: {
                            repository: item.repository.full_name,
                            path: item.path,
                            sha: item.sha,
                            score: item.score
                        },
                        confidence: 0.6
                    });
                }

                await this.sleep(this.config.rateLimit);

            } catch (error) {
                this.logger.error(`Failed to search for file pattern "${pattern}":`, error);
            }
        }

        return sources;
    }

    removeDuplicateRepos(repositories) {
        const seen = new Set();
        return repositories.filter(repo => {
            if (seen.has(repo.id)) {
                return false;
            }
            seen.add(repo.id);
            return true;
        });
    }

    async sleep(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }
}

export { GitHubMiner };