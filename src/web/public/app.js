class DolonDashboard {
    constructor() {
        this.map = null;
        this.markers = [];
        this.allIncidents = [];
        this.filters = {
            industries: [],
            countries: [],
            threatGroups: []
        };
        
        this.initializeMap();
        this.loadDashboardData();
        this.setupEventListeners();
        this.startAutoRefresh();
    }

    initializeMap() {
        // Initialize Leaflet map
        this.map = L.map('map').setView([20, 0], 2);

        // Dark theme map tiles
        L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
            attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> &copy; <a href="https://carto.com/attributions">CARTO</a>',
            subdomains: 'abcd',
            maxZoom: 19
        }).addTo(this.map);
    }

    async loadDashboardData() {
        try {
            // Load summary data
            const summaryResponse = await fetch('/api/dashboard/summary');
            const summary = await summaryResponse.json();
            this.updateStats(summary);
            this.updateRecentIncidents(summary.recentVictims);

            // Load map data
            const mapResponse = await fetch('/api/dashboard/map-data');
            const mapData = await mapResponse.json();
            this.allIncidents = mapData.markers;
            this.updateMap(mapData.markers);
            this.updateFilters(mapData.stats);

        } catch (error) {
            console.error('Error loading dashboard data:', error);
        }
    }

    updateStats(data) {
        document.getElementById('totalVictims').textContent = data.totalVictims.toLocaleString();
        document.getElementById('totalIocs').textContent = data.totalIoCs.toLocaleString();
        document.getElementById('threatGroups').textContent = data.topThreatGroups.length;
        
        const lastUpdated = new Date(data.lastUpdated);
        document.getElementById('lastUpdated').textContent = lastUpdated.toLocaleTimeString();
    }

    updateMap(incidents) {
        // Clear existing markers
        this.markers.forEach(marker => this.map.removeLayer(marker));
        this.markers = [];

        // Add new markers
        incidents.forEach(incident => {
            const severity = incident.severity || 'medium';
            const color = this.getSeverityColor(severity);
            
            const marker = L.circleMarker([incident.lat, incident.lng], {
                radius: this.getSeverityRadius(severity),
                fillColor: color,
                color: color,
                weight: 2,
                opacity: 0.8,
                fillOpacity: 0.6
            }).addTo(this.map);

            // Popup content
            const popupContent = `
                <div style="color: #333;">
                    <h3>${incident.company}</h3>
                    <p><strong>Industry:</strong> ${incident.industry || 'Unknown'}</p>
                    <p><strong>Threat Group:</strong> ${incident.threatGroup}</p>
                    <p><strong>Country:</strong> ${incident.country || 'Unknown'}</p>
                    <p><strong>Discovered:</strong> ${new Date(incident.discoveryDate).toLocaleDateString()}</p>
                    <p><strong>Severity:</strong> <span class="severity-${severity}">${severity.toUpperCase()}</span></p>
                    ${incident.description ? `<p><strong>Details:</strong> ${incident.description.substring(0, 100)}...</p>` : ''}
                </div>
            `;
            
            marker.bindPopup(popupContent);
            this.markers.push(marker);
        });
    }

    updateRecentIncidents(incidents) {
        const container = document.getElementById('recentIncidents');
        
        if (!incidents || incidents.length === 0) {
            container.innerHTML = '<h3><i class="fas fa-exclamation-triangle"></i> Recent Incidents</h3><div class="incident-item">No recent incidents found.</div>';
            return;
        }

        let html = '<h3><i class="fas fa-exclamation-triangle"></i> Recent Incidents</h3>';
        
        incidents.slice(0, 10).forEach(incident => {
            const date = new Date(incident.discoveredDate).toLocaleDateString();
            html += `
                <div class="incident-item">
                    <div class="incident-company">${incident.companyName}</div>
                    <div class="incident-details">
                        ${incident.threatGroup} • ${incident.industry || 'Unknown'} • ${date}
                    </div>
                </div>
            `;
        });
        
        container.innerHTML = html;
    }

    updateFilters(stats) {
        // Update industry filter
        const industrySelect = document.getElementById('industryFilter');
        industrySelect.innerHTML = '<option value="">All Industries</option>';
        Object.keys(stats.byIndustry || {}).sort().forEach(industry => {
            if (industry && industry !== 'unknown') {
                const option = document.createElement('option');
                option.value = industry;
                option.textContent = `${industry} (${stats.byIndustry[industry]})`;
                industrySelect.appendChild(option);
            }
        });

        // Update country filter
        const countrySelect = document.getElementById('countryFilter');
        countrySelect.innerHTML = '<option value="">All Countries</option>';
        Object.keys(stats.byCountry || {}).sort().forEach(country => {
            if (country && country !== 'unknown') {
                const option = document.createElement('option');
                option.value = country;
                option.textContent = `${country} (${stats.byCountry[country]})`;
                countrySelect.appendChild(option);
            }
        });
    }

    setupEventListeners() {
        // Search functionality
        const searchBox = document.getElementById('searchBox');
        searchBox.addEventListener('input', () => this.performSearch());

        // Filter changes
        ['industryFilter', 'countryFilter', 'threatGroupFilter', 'startDate', 'endDate'].forEach(id => {
            document.getElementById(id).addEventListener('change', () => this.performSearch());
        });
    }

    async performSearch() {
        const query = document.getElementById('searchBox').value;
        const industry = document.getElementById('industryFilter').value;
        const country = document.getElementById('countryFilter').value;
        const threatGroup = document.getElementById('threatGroupFilter').value;
        const startDate = document.getElementById('startDate').value;
        const endDate = document.getElementById('endDate').value;

        try {
            const params = new URLSearchParams();
            if (query) params.append('query', query);
            if (industry) params.append('industry', industry);
            if (country) params.append('country', country);
            if (threatGroup) params.append('threatGroup', threatGroup);
            if (startDate) params.append('startDate', startDate);
            if (endDate) params.append('endDate', endDate);

            const response = await fetch(`/api/search/incidents?${params.toString()}`);
            const data = await response.json();
            
            // Filter the map markers
            const filteredIncidents = this.allIncidents.filter(incident => {
                return data.results.some(result => 
                    result.companyName === incident.company && 
                    result.threatGroup === incident.threatGroup
                );
            });
            
            this.updateMap(filteredIncidents);
            this.updateRecentIncidents(data.results);
            
        } catch (error) {
            console.error('Error performing search:', error);
        }
    }

    getSeverityColor(severity) {
        const colors = {
            'critical': '#e74c3c',
            'high': '#f39c12',
            'medium': '#f1c40f',
            'low': '#27ae60'
        };
        return colors[severity] || colors['medium'];
    }

    getSeverityRadius(severity) {
        const sizes = {
            'critical': 12,
            'high': 10,
            'medium': 8,
            'low': 6
        };
        return sizes[severity] || sizes['medium'];
    }

    startAutoRefresh() {
        // Refresh data every 5 minutes
        setInterval(() => {
            this.loadDashboardData();
        }, 5 * 60 * 1000);
    }
}

// Initialize dashboard when page loads
document.addEventListener('DOMContentLoaded', () => {
    new DolonDashboard();
});