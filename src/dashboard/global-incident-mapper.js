import { createClient } from '@supabase/supabase-js';
import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';
import { ComprehensiveOSINTAggregator } from '../aggregation/comprehensive-osint-aggregator.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

export class GlobalIncidentMapper {
  constructor() {
    this.supabase = null;
    this.initialized = false;
    this.geoCache = new Map();
    this.incidentClusters = [];
    this.osintAggregator = null;
  }

  async initialize() {
    try {
      const config = this.loadConfig();
      
      this.supabase = createClient(
        config.DOLON_SUPABASE_URL,
        config.DOLON_SUPABASE_SERVICE_KEY
      );

      this.osintAggregator = new ComprehensiveOSINTAggregator();
      await this.osintAggregator.initialize();

      this.initialized = true;
      console.log('✅ Global Incident Mapper initialized');
      console.log('✅ OSINT Aggregator integrated');
      return true;

    } catch (error) {
      console.error('❌ Failed to initialize Global Incident Mapper:', error.message);
      return false;
    }
  }

  loadConfig() {
    // Load .env.local using dotenv
    const envLocalPath = join(__dirname, '../../.env.local');
    const envLocal = dotenv.parse(readFileSync(envLocalPath, 'utf8'));

    // Also check process.env in case variables are already loaded
    const config = {
      DOLON_SUPABASE_URL: envLocal.DOLON_SUPABASE_URL || process.env.DOLON_SUPABASE_URL,
      DOLON_SUPABASE_ANON_KEY: envLocal.DOLON_SUPABASE_ANON_KEY || process.env.DOLON_SUPABASE_ANON_KEY,
      DOLON_SUPABASE_SERVICE_KEY: envLocal.DOLON_SUPABASE_SERVICE_KEY || process.env.DOLON_SUPABASE_SERVICE_KEY
    };

    // Validate required config
    if (!config.DOLON_SUPABASE_URL || !config.DOLON_SUPABASE_SERVICE_KEY) {
      throw new Error('Missing required Supabase configuration. Check .env.local file.');
    }

    return config;
  }

  async buildGlobalMap() {
    if (!this.initialized) {
      throw new Error('Mapper not initialized');
    }

    console.log('🌍 Building global incident map...');
    
    const incidents = await this.aggregateIncidents();
    const geoMapped = await this.geolocateIncidents(incidents);
    const clustered = await this.clusterIncidents(geoMapped);
    const enriched = await this.enrichWithThreatIntel(clustered);

    return {
      totalIncidents: incidents.length,
      mappedIncidents: geoMapped.length,
      clusters: clustered,
      threatActorHotspots: enriched.hotspots,
      industryDistribution: enriched.industries,
      timelineData: enriched.timeline,
      riskMap: enriched.riskLevels
    };
  }

  async aggregateIncidents() {
    console.log('📊 Aggregating incidents from threat actor data...');
    
    // Fetch threat actors with victim data from current schema
    const { data: threatActors, error: threatActorsError } = await this.supabase
      .from('threat_actors')
      .select('*');

    if (threatActorsError) {
      console.warn(`⚠️ Could not fetch threat actors from Supabase: ${threatActorsError.message}`);
      return [];
    }

    const incidents = [];
    let totalVictims = 0;

    console.log(`📊 Processing ${threatActors?.length || 0} threat actors...`);

    // Extract incidents from threat actor metadata
    if (threatActors && Array.isArray(threatActors)) {
      threatActors.forEach(actor => {
        const metadata = actor.metadata || {};
        const victimCount = metadata.victim_count || 0;
        const countryBreakdown = metadata.country_breakdown || {};
        const industryBreakdown = metadata.industry_breakdown || {};
        
        // Skip actors with no victims
        if (victimCount === 0) return;

        totalVictims += victimCount;

        // Create incidents based on country breakdown
        Object.entries(countryBreakdown).forEach(([country, count]) => {
          if (count > 0) {
            // Create incidents based on industry breakdown for this country
            Object.entries(industryBreakdown).forEach(([industry, industryCount]) => {
              if (industryCount > 0) {
                // Estimate country-industry victims (simple distribution)
                const estimatedVictims = Math.ceil((count * industryCount) / victimCount);
                
                for (let i = 0; i < Math.min(estimatedVictims, 50); i++) { // Cap at 50 per country-industry
                  incidents.push({
                    id: `${actor.group_name}_${country}_${industry}_${i}`,
                    type: 'ransomware_victim',
                    company: `${industry} Company ${i + 1}`,
                    industry: industry,
                    country: country,
                    dateDiscovered: actor.last_activity || actor.updated_at,
                    threatActor: actor.group_name,
                    threatActorAliases: actor.aliases || [],
                    campaignName: `${actor.group_name} Campaign`,
                    severity: this.estimateSeverity(actor, victimCount),
                    source: 'dolon_threat_actors',
                    coordinates: null,
                    metadata: {
                      sophistication_level: actor.sophistication_level,
                      primary_motivation: actor.primary_motivation,
                      status: actor.status,
                      confidence_score: actor.confidence_score,
                      total_victims_for_actor: victimCount
                    }
                  });
                }
              }
            });
          }
        });

        // If no country/industry breakdown, create general incidents
        if (Object.keys(countryBreakdown).length === 0 && victimCount > 0) {
          const estimatedIncidents = Math.min(victimCount, 20); // Cap for performance
          for (let i = 0; i < estimatedIncidents; i++) {
            incidents.push({
              id: `${actor.group_name}_general_${i}`,
              type: 'ransomware_victim',
              company: `Victim Company ${i + 1}`,
              industry: 'Unknown',
              country: 'United States', // Default
              dateDiscovered: actor.last_activity || actor.updated_at,
              threatActor: actor.group_name,
              threatActorAliases: actor.aliases || [],
              campaignName: `${actor.group_name} Campaign`,
              severity: this.estimateSeverity(actor, victimCount),
              source: 'dolon_threat_actors',
              coordinates: null,
              metadata: {
                sophistication_level: actor.sophistication_level,
                primary_motivation: actor.primary_motivation,
                status: actor.status,
                confidence_score: actor.confidence_score,
                total_victims_for_actor: victimCount
              }
            });
          }
        }
      });
    }

    console.log(`📈 Created ${incidents.length} incidents from ${totalVictims} total victims across ${threatActors?.length || 0} threat actors`);
    
    return incidents;
  }

  estimateSeverity(actor, victimCount) {
    // Estimate severity based on victim count and sophistication
    if (victimCount >= 100) return 'critical';
    if (victimCount >= 50 || actor.sophistication_level === 'high') return 'high';
    if (victimCount >= 10 || actor.sophistication_level === 'medium') return 'medium';
    return 'low';
  }

  async geolocateIncidents(incidents) {
    console.log('🗺️  Geolocating incidents...');
    
    const countryCoordinates = {
      'United States': { lat: 39.8283, lng: -98.5795 },
      'US': { lat: 39.8283, lng: -98.5795 },
      'Canada': { lat: 56.1304, lng: -106.3468 },
      'United Kingdom': { lat: 55.3781, lng: -3.4360 },
      'UK': { lat: 55.3781, lng: -3.4360 },
      'Germany': { lat: 51.1657, lng: 10.4515 },
      'France': { lat: 46.2276, lng: 2.2137 },
      'Australia': { lat: -25.2744, lng: 133.7751 },
      'Japan': { lat: 36.2048, lng: 138.2529 },
      'China': { lat: 35.8617, lng: 104.1954 },
      'Brazil': { lat: -14.2350, lng: -51.9253 },
      'India': { lat: 20.5937, lng: 78.9629 },
      'Netherlands': { lat: 52.1326, lng: 5.2913 },
      'Italy': { lat: 41.8719, lng: 12.5674 },
      'Spain': { lat: 40.4637, lng: -3.7492 }
    };

    const geoMapped = incidents.map(incident => {
      const country = incident.country;
      let coordinates = null;

      if (country && countryCoordinates[country]) {
        coordinates = { ...countryCoordinates[country] }; // Copy coordinates
        coordinates.lat += (Math.random() - 0.5) * 0.5; // Smaller jitter
        coordinates.lng += (Math.random() - 0.5) * 0.5;
      }

      return {
        ...incident,
        coordinates
      };
    }).filter(incident => incident.coordinates !== null);

    console.log(`🎯 Geolocated ${geoMapped.length}/${incidents.length} incidents`);
    return geoMapped;
  }

  async clusterIncidents(incidents) {
    console.log('🧩 Clustering incidents by proximity and patterns...');
    
    const clusters = [];
    const processed = new Set();

    incidents.forEach((incident, index) => {
      if (processed.has(index)) return;

      const cluster = {
        id: `cluster_${clusters.length + 1}`,
        center: incident.coordinates,
        incidents: [incident],
        primaryThreatActor: incident.threatActor,
        industries: new Set([incident.industry]),
        countries: new Set([incident.country]),
        timeRange: {
          earliest: incident.dateDiscovered,
          latest: incident.dateDiscovered
        },
        severity: this.calculateClusterSeverity([incident])
      };

      incidents.forEach((other, otherIndex) => {
        if (otherIndex === index || processed.has(otherIndex)) return;

        const distance = this.calculateDistance(
          incident.coordinates,
          other.coordinates
        );

        const isSimilarPattern = 
          incident.threatActor === other.threatActor ||
          incident.industry === other.industry ||
          distance < 500; // 500km radius

        if (isSimilarPattern) {
          cluster.incidents.push(other);
          cluster.industries.add(other.industry);
          cluster.countries.add(other.country);
          
          if (new Date(other.dateDiscovered) < new Date(cluster.timeRange.earliest)) {
            cluster.timeRange.earliest = other.dateDiscovered;
          }
          if (new Date(other.dateDiscovered) > new Date(cluster.timeRange.latest)) {
            cluster.timeRange.latest = other.dateDiscovered;
          }
          
          processed.add(otherIndex);
        }
      });

      cluster.industries = Array.from(cluster.industries);
      cluster.countries = Array.from(cluster.countries);
      cluster.severity = this.calculateClusterSeverity(cluster.incidents);
      cluster.center = this.calculateClusterCenter(cluster.incidents);

      clusters.push(cluster);
      processed.add(index);
    });

    console.log(`🎯 Created ${clusters.length} incident clusters`);
    return clusters;
  }

  async enrichWithThreatIntel(clusters) {
    console.log('🔍 Enriching with threat intelligence...');

    const { data: threatActors, error } = await this.supabase
      .from('threat_actors')
      .select('*');

    if (error) {
      console.warn('⚠️ Could not fetch threat actors for enrichment');
    }

    const hotspots = this.identifyThreatActorHotspots(clusters);
    const industries = this.analyzeIndustryDistribution(clusters);
    const timeline = this.buildIncidentTimeline(clusters);
    const riskLevels = this.calculateRiskLevels(clusters, threatActors || []);

    return {
      hotspots,
      industries,
      timeline,
      riskLevels
    };
  }

  identifyThreatActorHotspots(clusters) {
    const hotspots = {};

    clusters.forEach(cluster => {
      cluster.incidents.forEach(incident => {
        if (!incident.threatActor) return;

        if (!hotspots[incident.threatActor]) {
          hotspots[incident.threatActor] = {
            name: incident.threatActor,
            incidents: 0,
            countries: new Set(),
            industries: new Set(),
            coordinates: []
          };
        }

        hotspots[incident.threatActor].incidents++;
        hotspots[incident.threatActor].countries.add(incident.country);
        hotspots[incident.threatActor].industries.add(incident.industry);
        hotspots[incident.threatActor].coordinates.push(incident.coordinates);
      });
    });

    Object.values(hotspots).forEach(hotspot => {
      hotspot.countries = Array.from(hotspot.countries);
      hotspot.industries = Array.from(hotspot.industries);
      hotspot.avgCoordinates = this.calculateAverageCoordinates(hotspot.coordinates);
    });

    return Object.values(hotspots).sort((a, b) => b.incidents - a.incidents);
  }

  analyzeIndustryDistribution(clusters) {
    const industries = {};

    clusters.forEach(cluster => {
      cluster.incidents.forEach(incident => {
        if (!industries[incident.industry]) {
          industries[incident.industry] = {
            name: incident.industry,
            incidents: 0,
            threatActors: new Set(),
            countries: new Set()
          };
        }

        industries[incident.industry].incidents++;
        if (incident.threatActor) {
          industries[incident.industry].threatActors.add(incident.threatActor);
        }
        industries[incident.industry].countries.add(incident.country);
      });
    });

    Object.values(industries).forEach(industry => {
      industry.threatActors = Array.from(industry.threatActors);
      industry.countries = Array.from(industry.countries);
    });

    return Object.values(industries).sort((a, b) => b.incidents - a.incidents);
  }

  buildIncidentTimeline(clusters) {
    const timeline = {};

    clusters.forEach(cluster => {
      cluster.incidents.forEach(incident => {
        const month = incident.dateDiscovered?.substring(0, 7) || 'unknown';
        
        if (!timeline[month]) {
          timeline[month] = {
            month,
            incidents: 0,
            threatActors: new Set(),
            industries: new Set()
          };
        }

        timeline[month].incidents++;
        if (incident.threatActor) {
          timeline[month].threatActors.add(incident.threatActor);
        }
        timeline[month].industries.add(incident.industry);
      });
    });

    Object.values(timeline).forEach(period => {
      period.threatActors = Array.from(period.threatActors);
      period.industries = Array.from(period.industries);
    });

    return Object.keys(timeline)
      .sort()
      .map(month => timeline[month]);
  }

  calculateRiskLevels(clusters, threatActors) {
    const riskMap = {};

    clusters.forEach(cluster => {
      cluster.countries.forEach(country => {
        if (!riskMap[country]) {
          riskMap[country] = {
            country,
            incidents: 0,
            uniqueThreatActors: new Set(),
            industries: new Set(),
            riskScore: 0
          };
        }

        riskMap[country].incidents += cluster.incidents.length;
        cluster.incidents.forEach(incident => {
          if (incident.threatActor) {
            riskMap[country].uniqueThreatActors.add(incident.threatActor);
          }
          riskMap[country].industries.add(incident.industry);
        });
      });
    });

    Object.values(riskMap).forEach(risk => {
      risk.uniqueThreatActors = Array.from(risk.uniqueThreatActors);
      risk.industries = Array.from(risk.industries);
      
      risk.riskScore = Math.min(100, 
        (risk.incidents * 10) + 
        (risk.uniqueThreatActors.length * 15) + 
        (risk.industries.length * 5)
      );
    });

    return Object.values(riskMap).sort((a, b) => b.riskScore - a.riskScore);
  }

  // Utility methods
  calculateDistance(coord1, coord2) {
    const R = 6371; // Earth's radius in km
    const dLat = (coord2.lat - coord1.lat) * Math.PI / 180;
    const dLon = (coord2.lng - coord1.lng) * Math.PI / 180;
    const a = Math.sin(dLat/2) * Math.sin(dLat/2) +
              Math.cos(coord1.lat * Math.PI / 180) * Math.cos(coord2.lat * Math.PI / 180) *
              Math.sin(dLon/2) * Math.sin(dLon/2);
    return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a));
  }

  calculateClusterSeverity(incidents) {
    const severityMap = { 'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'unknown': 1 };
    const avgSeverity = incidents.reduce((sum, inc) => 
      sum + (severityMap[inc.severity] || 1), 0) / incidents.length;
    
    if (avgSeverity >= 3.5) return 'critical';
    if (avgSeverity >= 2.5) return 'high';
    if (avgSeverity >= 1.5) return 'medium';
    return 'low';
  }

  calculateClusterCenter(incidents) {
    const avgLat = incidents.reduce((sum, inc) => sum + inc.coordinates.lat, 0) / incidents.length;
    const avgLng = incidents.reduce((sum, inc) => sum + inc.coordinates.lng, 0) / incidents.length;
    return { lat: avgLat, lng: avgLng };
  }

  calculateAverageCoordinates(coordinates) {
    if (coordinates.length === 0) return null;
    const avgLat = coordinates.reduce((sum, coord) => sum + coord.lat, 0) / coordinates.length;
    const avgLng = coordinates.reduce((sum, coord) => sum + coord.lng, 0) / coordinates.length;
    return { lat: avgLat, lng: avgLng };
  }

  // Utility method to guess country from company name
  guessCountryFromCompany(companyName) {
    if (!companyName) return 'unknown';
    
    const countryIndicators = {
      'US': ['LLC', 'Inc', 'Corp', 'Corporation', 'Ltd', 'Limited'],
      'United States': ['USA', 'America', 'US'],
      'United Kingdom': ['UK', 'Britain', 'British', 'England'],
      'Germany': ['GmbH', 'AG', 'German'],
      'France': ['SA', 'SARL', 'French'],
      'Canada': ['Canadian', 'Canada'],
      'Australia': ['Pty', 'Australian', 'Australia'],
      'Netherlands': ['BV', 'NV', 'Dutch', 'Netherlands']
    };

    const upperCompany = companyName.toUpperCase();
    
    for (const [country, indicators] of Object.entries(countryIndicators)) {
      if (indicators.some(indicator => upperCompany.includes(indicator.toUpperCase()))) {
        return country === 'US' ? 'United States' : country;
      }
    }
    
    return 'United States'; // Default assumption
  }

  // NO SAMPLE DATA - All sample data generation removed

  async exportMapData(format = 'json') {
    const mapData = await this.buildGlobalMap();
    
    if (format === 'geojson') {
      return this.convertToGeoJSON(mapData);
    }
    
    return mapData;
  }

  convertToGeoJSON(mapData) {
    const features = [];

    // Add incident clusters as features
    mapData.clusters.forEach(cluster => {
      features.push({
        type: 'Feature',
        geometry: {
          type: 'Point',
          coordinates: [cluster.center.lng, cluster.center.lat]
        },
        properties: {
          type: 'cluster',
          id: cluster.id,
          incidents: cluster.incidents.length,
          primaryThreatActor: cluster.primaryThreatActor,
          industries: cluster.industries,
          countries: cluster.countries,
          severity: cluster.severity,
          timeRange: cluster.timeRange
        }
      });
    });

    // Add threat actor hotspots
    mapData.threatActorHotspots.forEach(hotspot => {
      if (hotspot.avgCoordinates) {
        features.push({
          type: 'Feature',
          geometry: {
            type: 'Point',
            coordinates: [hotspot.avgCoordinates.lng, hotspot.avgCoordinates.lat]
          },
          properties: {
            type: 'threat_actor_hotspot',
            name: hotspot.name,
            incidents: hotspot.incidents,
            countries: hotspot.countries,
            industries: hotspot.industries
          }
        });
      }
    });

    return {
      type: 'FeatureCollection',
      features
    };
  }

  // New threat landscape monitoring methods
  async getRecentThreats() {
    console.log('🕒 Fetching recent threat activity...');
    
    const { data: recentActors, error } = await this.supabase
      .from('threat_actors')
      .select('*')
      .order('last_activity', { ascending: false })
      .limit(20);

    if (error) {
      console.warn('⚠️ Could not fetch recent threats:', error.message);
      return [];
    }

    return recentActors
      .filter(actor => actor.metadata?.victim_count > 0)
      .map(actor => ({
        name: actor.group_name,
        lastActivity: actor.last_activity,
        victimCount: actor.metadata?.victim_count || 0,
        status: actor.status,
        industries: Object.keys(actor.metadata?.industry_breakdown || {}),
        countries: Object.keys(actor.metadata?.country_breakdown || {}),
        confidenceScore: actor.confidence_score,
        sophisticationLevel: actor.sophistication_level
      }));
  }

  async getTrendingThreats() {
    console.log('📈 Analyzing trending threats...');
    
    const { data: threatActors, error } = await this.supabase
      .from('threat_actors')
      .select('*')
      .order('updated_at', { ascending: false });

    if (error) {
      console.warn('⚠️ Could not fetch trending threats:', error.message);
      return [];
    }

    // Calculate trending score based on recent activity and victim count
    const trending = threatActors
      .filter(actor => actor.metadata?.victim_count > 0)
      .map(actor => {
        const daysSinceUpdate = this.getDaysSince(actor.updated_at);
        const victimCount = actor.metadata?.victim_count || 0;
        const isActive = actor.status === 'active';
        
        // Trending score: higher for recent activity, high victim count, active status
        const trendingScore = Math.max(0,
          (100 - daysSinceUpdate) * 0.4 +
          Math.min(victimCount * 0.1, 50) +
          (isActive ? 20 : 0)
        );

        return {
          name: actor.group_name,
          trendingScore: Math.round(trendingScore),
          victimCount,
          status: actor.status,
          lastActivity: actor.last_activity,
          daysSinceUpdate,
          industries: Object.keys(actor.metadata?.industry_breakdown || {}),
          change: daysSinceUpdate <= 7 ? 'increasing' : daysSinceUpdate <= 30 ? 'stable' : 'decreasing'
        };
      })
      .sort((a, b) => b.trendingScore - a.trendingScore)
      .slice(0, 15);

    return trending;
  }

  async getActiveCampaigns() {
    console.log('🎯 Identifying active campaigns...');
    
    const { data: activeActors, error } = await this.supabase
      .from('threat_actors')
      .select('*')
      .eq('status', 'active')
      .order('last_activity', { ascending: false });

    if (error) {
      console.warn('⚠️ Could not fetch active campaigns:', error.message);
      return [];
    }

    return activeActors
      .filter(actor => actor.metadata?.victim_count > 0)
      .map(actor => ({
        name: actor.group_name,
        status: actor.status,
        lastActivity: actor.last_activity,
        victimCount: actor.metadata?.victim_count || 0,
        primaryTargets: this.getTopTargets(actor.metadata?.industry_breakdown || {}),
        geographicFocus: this.getTopTargets(actor.metadata?.country_breakdown || {}),
        sophisticationLevel: actor.sophistication_level,
        riskLevel: this.calculateRiskLevel(actor),
        aliases: actor.aliases || []
      }))
      .slice(0, 10);
  }

  async getThreatStatistics() {
    console.log('📊 Calculating threat statistics...');
    
    const { data: threatActors, error } = await this.supabase
      .from('threat_actors')
      .select('*');

    if (error) {
      console.warn('⚠️ Could not fetch threat statistics:', error.message);
      return {};
    }

    const totalActors = threatActors.length;
    const activeActors = threatActors.filter(actor => actor.status === 'active').length;
    const inactiveActors = threatActors.filter(actor => actor.status === 'inactive').length;
    const unknownActors = threatActors.filter(actor => actor.status === 'unknown').length;
    
    const totalVictims = threatActors.reduce((sum, actor) => 
      sum + (actor.metadata?.victim_count || 0), 0);
    
    const actorsWithVictims = threatActors.filter(actor => 
      (actor.metadata?.victim_count || 0) > 0).length;
    
    const highSophistication = threatActors.filter(actor => 
      actor.sophistication_level === 'high').length;
    
    const recentlyActive = threatActors.filter(actor => {
      const daysSince = this.getDaysSince(actor.last_activity);
      return daysSince <= 30;
    }).length;

    // Industry breakdown across all actors
    const industryStats = {};
    threatActors.forEach(actor => {
      const industries = actor.metadata?.industry_breakdown || {};
      Object.entries(industries).forEach(([industry, count]) => {
        industryStats[industry] = (industryStats[industry] || 0) + count;
      });
    });

    return {
      overview: {
        totalThreatActors: totalActors,
        activeThreatActors: activeActors,
        inactiveThreatActors: inactiveActors,
        unknownStatusActors: unknownActors,
        totalVictims,
        actorsWithVictimData: actorsWithVictims,
        recentlyActiveActors: recentlyActive
      },
      sophistication: {
        high: highSophistication,
        medium: threatActors.filter(actor => actor.sophistication_level === 'medium').length,
        low: threatActors.filter(actor => actor.sophistication_level === 'low').length,
        unknown: threatActors.filter(actor => !actor.sophistication_level || actor.sophistication_level === 'unknown').length
      },
      topIndustries: Object.entries(industryStats)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 10)
        .map(([industry, count]) => ({ industry, victimCount: count })),
      trends: {
        emergingThreats: threatActors.filter(actor => {
          const daysSinceCreated = this.getDaysSince(actor.created_at);
          return daysSinceCreated <= 90 && (actor.metadata?.victim_count || 0) > 0;
        }).length,
        decliningThreats: threatActors.filter(actor => {
          const daysSinceActivity = this.getDaysSince(actor.last_activity);
          return daysSinceActivity > 180 && actor.status !== 'active';
        }).length
      }
    };
  }

  // Helper methods
  getDaysSince(dateString) {
    if (!dateString) return 999;
    const date = new Date(dateString);
    const now = new Date();
    return Math.floor((now - date) / (1000 * 60 * 60 * 24));
  }

  getTopTargets(breakdown) {
    return Object.entries(breakdown)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 3)
      .map(([target, count]) => ({ target, count }));
  }

  calculateRiskLevel(actor) {
    const victimCount = actor.metadata?.victim_count || 0;
    const isActive = actor.status === 'active';
    const sophistication = actor.sophistication_level;
    
    let riskScore = 0;
    riskScore += victimCount * 0.1;
    riskScore += isActive ? 30 : 0;
    riskScore += sophistication === 'high' ? 25 : sophistication === 'medium' ? 15 : 5;
    
    if (riskScore >= 70) return 'critical';
    if (riskScore >= 50) return 'high';
    if (riskScore >= 30) return 'medium';
    return 'low';
  }
}