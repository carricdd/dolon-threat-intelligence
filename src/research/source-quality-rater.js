/**
 * Source Quality Rater - Comprehensive quality assessment for discovered threat intelligence sources
 * Evaluates sources based on multiple criteria and assigns confidence scores
 */

import { URL } from 'url';
import winston from 'winston';

class SourceQualityRater {
    constructor(config = {}) {
        this.config = {
            minScore: config.minScore || 0.3,
            maxRiskFactors: config.maxRiskFactors || 3,
            ...config
        };

        this.logger = config.logger || winston.createLogger({
            level: 'info',
            format: winston.format.simple()
        });

        // Domain reputation scoring
        this.domainReputations = {
            // Government and educational institutions
            '.gov': { score: 0.9, trust: 'government' },
            '.edu': { score: 0.8, trust: 'educational' },
            '.mil': { score: 0.85, trust: 'military' },
            
            // Well-known security organizations
            'abuse.ch': { score: 0.95, trust: 'established_security_org' },
            'virustotal.com': { score: 0.9, trust: 'established_security_org' },
            'hybrid-analysis.com': { score: 0.85, trust: 'established_security_org' },
            'malware.news': { score: 0.8, trust: 'security_news' },
            'spamhaus.org': { score: 0.9, trust: 'established_security_org' },
            'dshield.org': { score: 0.85, trust: 'established_security_org' },
            'sans.org': { score: 0.85, trust: 'established_security_org' },
            'team-cymru.com': { score: 0.8, trust: 'security_research' },
            'emergingthreats.net': { score: 0.8, trust: 'threat_intel' },
            'malwaredomainlist.com': { score: 0.75, trust: 'community' },
            'phishtank.com': { score: 0.8, trust: 'phishing_detection' },
            'openphish.com': { score: 0.75, trust: 'phishing_detection' },
            'malc0de.com': { score: 0.7, trust: 'community' },
            'urlhaus.abuse.ch': { score: 0.9, trust: 'established_security_org' },
            'feodotracker.abuse.ch': { score: 0.9, trust: 'established_security_org' },
            'threatfox.abuse.ch': { score: 0.9, trust: 'established_security_org' },
            
            // Commercial security vendors
            'crowdstrike.com': { score: 0.85, trust: 'commercial_vendor' },
            'fireeye.com': { score: 0.85, trust: 'commercial_vendor' },
            'symantec.com': { score: 0.8, trust: 'commercial_vendor' },
            'kaspersky.com': { score: 0.8, trust: 'commercial_vendor' },
            'checkpoint.com': { score: 0.8, trust: 'commercial_vendor' },
            'paloaltonetworks.com': { score: 0.8, trust: 'commercial_vendor' },
            
            // Research institutions
            'cert.org': { score: 0.85, trust: 'cert' },
            'cisa.gov': { score: 0.9, trust: 'government' },
            'ncsc.gov.uk': { score: 0.85, trust: 'government' },
            'bsi.bund.de': { score: 0.8, trust: 'government' },
            'anssi.gouv.fr': { score: 0.8, trust: 'government' }
        };

        // Content quality indicators
        this.qualityIndicators = {
            // High quality indicators
            api_documentation: 0.15,
            structured_data: 0.2,
            regular_updates: 0.15,
            multiple_formats: 0.1,
            threat_categories: 0.1,
            attribution_info: 0.1,
            confidence_scores: 0.1,
            contact_info: 0.05,
            clear_methodology: 0.1,
            
            // Context indicators
            academic_references: 0.08,
            industry_recognition: 0.12,
            community_validation: 0.08,
            open_source: 0.07,
            commercial_backing: 0.08
        };

        // Risk factors that reduce quality score
        this.riskFactors = {
            // High risk
            no_https: { weight: 0.3, severity: 'high' },
            suspicious_domain: { weight: 0.4, severity: 'high' },
            no_contact_info: { weight: 0.1, severity: 'medium' },
            broken_links: { weight: 0.15, severity: 'medium' },
            outdated_content: { weight: 0.2, severity: 'medium' },
            
            // Medium risk
            unknown_organization: { weight: 0.1, severity: 'medium' },
            limited_documentation: { weight: 0.08, severity: 'low' },
            single_person_project: { weight: 0.05, severity: 'low' },
            no_version_control: { weight: 0.05, severity: 'low' },
            
            // Low risk
            generic_description: { weight: 0.03, severity: 'low' },
            minimal_metadata: { weight: 0.02, severity: 'low' }
        };

        // Category classification
        this.categories = {
            api: {
                keywords: ['api', 'feed', 'rest', 'json', 'xml', 'endpoint'],
                patterns: [/\/api\//i, /feed/i, /json/i, /xml/i]
            },
            database: {
                keywords: ['database', 'list', 'collection', 'repository', 'archive'],
                patterns: [/db/i, /database/i, /list/i, /collection/i]
            },
            tool: {
                keywords: ['tool', 'scanner', 'analyzer', 'framework', 'platform'],
                patterns: [/tool/i, /scanner/i, /analyzer/i, /framework/i]
            },
            analysis: {
                keywords: ['analysis', 'research', 'report', 'intelligence', 'insight'],
                patterns: [/analysis/i, /research/i, /report/i, /intelligence/i]
            },
            news: {
                keywords: ['news', 'blog', 'article', 'bulletin', 'alert'],
                patterns: [/news/i, /blog/i, /article/i, /alert/i]
            }
        };
    }

    async assessSource(source) {
        this.logger.debug(`Assessing quality for source: ${source.url}`);
        
        const assessment = {
            sourceId: source.id,
            url: source.url,
            score: 0,
            category: 'unknown',
            reasons: [],
            risks: [],
            recommendations: [],
            assessedAt: new Date().toISOString()
        };

        try {
            // Multiple assessment dimensions
            const domainScore = this.assessDomain(source, assessment);
            const contentScore = this.assessContent(source, assessment);
            const contextScore = this.assessContext(source, assessment);
            const categoryScore = this.assessCategory(source, assessment);
            
            // Risk assessment
            const riskPenalty = this.assessRisks(source, assessment);
            
            // Calculate weighted final score
            const baseScore = (
                domainScore * 0.3 +
                contentScore * 0.25 +
                contextScore * 0.25 +
                categoryScore * 0.2
            );
            
            assessment.score = Math.max(0, baseScore - riskPenalty);
            
            // Generate recommendations
            assessment.recommendations = this.generateRecommendations(assessment, source);
            
            this.logger.debug(`Assessment completed for ${source.url}: score ${assessment.score}`);

        } catch (error) {
            this.logger.error(`Failed to assess source ${source.url}:`, error);
            assessment.score = 0;
            assessment.risks.push({ type: 'assessment_error', message: error.message });
        }

        return assessment;
    }

    assessDomain(source, assessment) {
        let domainScore = 0.5; // Base domain score
        
        try {
            const url = new URL(source.url);
            const hostname = url.hostname.toLowerCase();
            
            // Check domain reputation
            for (const [domain, reputation] of Object.entries(this.domainReputations)) {
                if (hostname.includes(domain)) {
                    domainScore = reputation.score;
                    assessment.reasons.push({
                        type: 'domain_reputation',
                        value: reputation.trust,
                        impact: 'positive',
                        weight: 0.3
                    });
                    break;
                }
            }
            
            // TLD assessment
            const tld = hostname.split('.').pop();
            if (['.gov', '.edu', '.mil', '.org'].includes('.' + tld)) {
                domainScore += 0.1;
                assessment.reasons.push({
                    type: 'trusted_tld',
                    value: tld,
                    impact: 'positive',
                    weight: 0.1
                });
            }
            
            // HTTPS check
            if (url.protocol === 'https:') {
                domainScore += 0.1;
                assessment.reasons.push({
                    type: 'secure_protocol',
                    value: 'HTTPS',
                    impact: 'positive',
                    weight: 0.1
                });
            } else {
                assessment.risks.push({
                    type: 'no_https',
                    message: 'Source does not use HTTPS',
                    severity: 'high'
                });
            }
            
            // Domain age and structure assessment (simplified)
            if (hostname.split('.').length >= 3 && !hostname.includes('blogspot') && !hostname.includes('wordpress')) {
                domainScore += 0.05;
                assessment.reasons.push({
                    type: 'established_domain',
                    value: 'Proper domain structure',
                    impact: 'positive',
                    weight: 0.05
                });
            }

        } catch (error) {
            assessment.risks.push({
                type: 'invalid_url',
                message: 'Invalid or malformed URL',
                severity: 'high'
            });
            return 0.1;
        }
        
        return Math.min(domainScore, 1.0);
    }

    assessContent(source, assessment) {
        let contentScore = 0.4; // Base content score
        
        // Assess based on available metadata
        const description = (source.description || '').toLowerCase();
        const name = (source.name || '').toLowerCase();
        const url = source.url.toLowerCase();
        const content = `${name} ${description} ${url}`;
        
        // API/Feed indicators
        if (content.match(/api|feed|rest|json|xml/)) {
            contentScore += 0.2;
            assessment.reasons.push({
                type: 'structured_api',
                value: 'API or feed detected',
                impact: 'positive',
                weight: 0.2
            });
        }
        
        // Threat intelligence keywords
        const threatIntelKeywords = [
            'threat intelligence', 'ioc', 'indicator', 'malware', 'cybersecurity',
            'breach', 'vulnerability', 'exploit', 'ransomware', 'phishing',
            'botnet', 'c2', 'command and control', 'attribution', 'apt',
            'advanced persistent threat'
        ];
        
        const keywordMatches = threatIntelKeywords.filter(keyword => content.includes(keyword));
        if (keywordMatches.length > 0) {
            const keywordScore = Math.min(keywordMatches.length * 0.05, 0.2);
            contentScore += keywordScore;
            assessment.reasons.push({
                type: 'threat_intel_keywords',
                value: `${keywordMatches.length} relevant keywords found`,
                impact: 'positive',
                weight: keywordScore
            });
        }
        
        // Quality indicators in description
        const qualityKeywords = [
            'updated', 'real-time', 'daily', 'hourly', 'automated',
            'curated', 'validated', 'research', 'analysis', 'academic'
        ];
        
        const qualityMatches = qualityKeywords.filter(keyword => content.includes(keyword));
        if (qualityMatches.length > 0) {
            const qualityScore = Math.min(qualityMatches.length * 0.03, 0.15);
            contentScore += qualityScore;
            assessment.reasons.push({
                type: 'quality_indicators',
                value: `Quality keywords: ${qualityMatches.join(', ')}`,
                impact: 'positive',
                weight: qualityScore
            });
        }
        
        // Check for poor content indicators
        if (description.length < 20) {
            assessment.risks.push({
                type: 'minimal_description',
                message: 'Very brief or missing description',
                severity: 'low'
            });
        }
        
        if (!description || description.includes('lorem ipsum')) {
            assessment.risks.push({
                type: 'placeholder_content',
                message: 'Placeholder or missing content detected',
                severity: 'medium'
            });
        }
        
        return Math.min(contentScore, 1.0);
    }

    assessContext(source, assessment) {
        let contextScore = 0.4; // Base context score
        
        // Discovery agent bonus
        if (source.discoveryAgent) {
            switch (source.discoveryAgent) {
                case 'github':
                    if (source.metadata?.stars > 10) {
                        contextScore += 0.1;
                        assessment.reasons.push({
                            type: 'github_stars',
                            value: `${source.metadata.stars} GitHub stars`,
                            impact: 'positive',
                            weight: 0.1
                        });
                    }
                    break;
                    
                case 'webcrawler':
                    if (source.metadata?.foundIn?.toLowerCase().includes('resources')) {
                        contextScore += 0.15;
                        assessment.reasons.push({
                            type: 'found_in_resources',
                            value: 'Found in resources section',
                            impact: 'positive',
                            weight: 0.15
                        });
                    }
                    break;
                    
                case 'newsmonitor':
                    contextScore += 0.1;
                    assessment.reasons.push({
                        type: 'news_mention',
                        value: 'Mentioned in security news',
                        impact: 'positive',
                        weight: 0.1
                    });
                    break;
            }
        }
        
        // Source type assessment
        if (source.sourceType) {
            switch (source.sourceType) {
                case 'github_repository':
                    if (source.metadata?.language) {
                        contextScore += 0.05;
                        assessment.reasons.push({
                            type: 'code_repository',
                            value: `${source.metadata.language} repository`,
                            impact: 'positive',
                            weight: 0.05
                        });
                    }
                    break;
                    
                case 'academic_paper':
                    contextScore += 0.2;
                    assessment.reasons.push({
                        type: 'academic_source',
                        value: 'Academic research paper',
                        impact: 'positive',
                        weight: 0.2
                    });
                    break;
                    
                case 'government_report':
                    contextScore += 0.25;
                    assessment.reasons.push({
                        type: 'government_source',
                        value: 'Government report',
                        impact: 'positive',
                        weight: 0.25
                    });
                    break;
            }
        }
        
        // Confidence from discovery agent
        if (source.confidence && source.confidence > 0.7) {
            const confidenceBonus = (source.confidence - 0.7) * 0.3;
            contextScore += confidenceBonus;
            assessment.reasons.push({
                type: 'discovery_confidence',
                value: `High discovery confidence: ${source.confidence}`,
                impact: 'positive',
                weight: confidenceBonus
            });
        }
        
        return Math.min(contextScore, 1.0);
    }

    assessCategory(source, assessment) {
        let categoryScore = 0.5; // Base category score
        
        const url = source.url.toLowerCase();
        const description = (source.description || '').toLowerCase();
        const name = (source.name || '').toLowerCase();
        const content = `${url} ${description} ${name}`;
        
        // Determine category
        let bestCategory = 'unknown';
        let bestCategoryScore = 0;
        
        for (const [categoryName, categoryDef] of Object.entries(this.categories)) {
            let score = 0;
            
            // Keyword matching
            const keywordMatches = categoryDef.keywords.filter(keyword => content.includes(keyword));
            score += keywordMatches.length * 0.1;
            
            // Pattern matching
            const patternMatches = categoryDef.patterns.filter(pattern => pattern.test(content));
            score += patternMatches.length * 0.15;
            
            if (score > bestCategoryScore) {
                bestCategoryScore = score;
                bestCategory = categoryName;
            }
        }
        
        assessment.category = bestCategory;
        
        // Category-specific scoring
        switch (bestCategory) {
            case 'api':
                categoryScore = 0.9; // APIs are highly valuable
                assessment.reasons.push({
                    type: 'api_category',
                    value: 'Identified as API/feed source',
                    impact: 'positive',
                    weight: 0.4
                });
                break;
                
            case 'database':
                categoryScore = 0.8; // Databases are valuable
                assessment.reasons.push({
                    type: 'database_category',
                    value: 'Identified as database/collection',
                    impact: 'positive',
                    weight: 0.3
                });
                break;
                
            case 'tool':
                categoryScore = 0.7; // Tools are moderately valuable
                assessment.reasons.push({
                    type: 'tool_category',
                    value: 'Identified as security tool',
                    impact: 'positive',
                    weight: 0.2
                });
                break;
                
            case 'analysis':
                categoryScore = 0.75; // Analysis sources are valuable
                assessment.reasons.push({
                    type: 'analysis_category',
                    value: 'Identified as analysis/research source',
                    impact: 'positive',
                    weight: 0.25
                });
                break;
                
            case 'news':
                categoryScore = 0.6; // News sources are moderately valuable
                assessment.reasons.push({
                    type: 'news_category',
                    value: 'Identified as news/blog source',
                    impact: 'positive',
                    weight: 0.1
                });
                break;
                
            default:
                categoryScore = 0.4; // Unknown category
                assessment.risks.push({
                    type: 'unknown_category',
                    message: 'Unable to categorize source type',
                    severity: 'low'
                });
        }
        
        return categoryScore;
    }

    assessRisks(source, assessment) {
        let totalRiskPenalty = 0;
        
        const url = source.url.toLowerCase();
        const description = (source.description || '').toLowerCase();
        
        // Check for various risk factors
        
        // No HTTPS (already checked in domain assessment)
        if (!url.startsWith('https://')) {
            const penalty = this.riskFactors.no_https.weight;
            totalRiskPenalty += penalty;
            // Risk already added in domain assessment
        }
        
        // Suspicious domains
        const suspiciousTlds = ['.tk', '.ml', '.cf', '.ga'];
        if (suspiciousTlds.some(tld => url.includes(tld))) {
            const penalty = this.riskFactors.suspicious_domain.weight;
            totalRiskPenalty += penalty;
            assessment.risks.push({
                type: 'suspicious_domain',
                message: 'Domain uses suspicious TLD',
                severity: 'high',
                penalty: penalty
            });
        }
        
        // No contact information indicators
        if (!description.includes('contact') && !description.includes('email') && !description.includes('@')) {
            const penalty = this.riskFactors.no_contact_info.weight;
            totalRiskPenalty += penalty;
            assessment.risks.push({
                type: 'no_contact_info',
                message: 'No contact information apparent',
                severity: 'medium',
                penalty: penalty
            });
        }
        
        // Generic or minimal description
        if (description.length < 20 || description.includes('placeholder')) {
            const penalty = this.riskFactors.generic_description.weight;
            totalRiskPenalty += penalty;
            assessment.risks.push({
                type: 'generic_description',
                message: 'Generic or minimal description',
                severity: 'low',
                penalty: penalty
            });
        }
        
        // Unknown organization (simplified check)
        try {
            const hostname = new URL(source.url).hostname;
            if (!this.domainReputations[hostname] && !hostname.includes('.gov') && !hostname.includes('.edu')) {
                const penalty = this.riskFactors.unknown_organization.weight;
                totalRiskPenalty += penalty;
                assessment.risks.push({
                    type: 'unknown_organization',
                    message: 'Unknown organization or individual',
                    severity: 'medium',
                    penalty: penalty
                });
            }
        } catch {
            // URL parsing error already handled elsewhere
        }
        
        return Math.min(totalRiskPenalty, 0.5); // Cap risk penalty at 50%
    }

    generateRecommendations(assessment, source) {
        const recommendations = [];
        
        // Score-based recommendations
        if (assessment.score >= 0.8) {
            recommendations.push({
                type: 'integration',
                priority: 'high',
                message: 'High-quality source ready for integration into Dolon platform',
                action: 'integrate'
            });
        } else if (assessment.score >= 0.6) {
            recommendations.push({
                type: 'review',
                priority: 'medium',
                message: 'Good quality source, recommend manual review before integration',
                action: 'manual_review'
            });
        } else if (assessment.score >= 0.4) {
            recommendations.push({
                type: 'investigate',
                priority: 'low',
                message: 'Moderate quality source, requires investigation and validation',
                action: 'investigate'
            });
        } else {
            recommendations.push({
                type: 'reject',
                priority: 'low',
                message: 'Low quality source, not recommended for integration',
                action: 'reject'
            });
        }
        
        // Risk-based recommendations
        const highRisks = assessment.risks.filter(r => r.severity === 'high');
        if (highRisks.length > 0) {
            recommendations.push({
                type: 'security',
                priority: 'high',
                message: `Address security concerns: ${highRisks.map(r => r.type).join(', ')}`,
                action: 'security_review'
            });
        }
        
        // Category-based recommendations
        if (assessment.category === 'api') {
            recommendations.push({
                type: 'api_integration',
                priority: 'medium',
                message: 'API source detected, consider automated integration and testing',
                action: 'api_test'
            });
        }
        
        // Enhancement recommendations
        if (assessment.reasons.filter(r => r.type === 'quality_indicators').length === 0) {
            recommendations.push({
                type: 'enhancement',
                priority: 'low',
                message: 'Limited quality information available, consider manual verification',
                action: 'manual_verification'
            });
        }
        
        return recommendations;
    }
}

export { SourceQualityRater };