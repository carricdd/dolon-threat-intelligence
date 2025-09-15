#!/bin/bash

# 🚀 DOLON TEAM SETUP SCRIPT
# Quick setup for new team members
# Usage: ./team-setup.sh [team-member-name]

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
NC='\033[0m' # No Color

log() {
    echo -e "${BLUE}[$(date +'%H:%M:%S')]${NC} $1"
}

success() {
    echo -e "${GREEN}[$(date +'%H:%M:%S')] ✅${NC} $1"
}

warn() {
    echo -e "${YELLOW}[$(date +'%H:%M:%S')] ⚠️${NC} $1"
}

error() {
    echo -e "${RED}[$(date +'%H:%M:%S')] ❌${NC} $1"
}

header() {
    echo -e "${PURPLE}$1${NC}"
}

show_banner() {
    echo ""
    echo "🌍 =============================================== 🌍"
    echo "   DOLON THREAT INTELLIGENCE PLATFORM"
    echo "   Team Member Setup Script"
    echo "   🔒 Defensive Security & Threat Hunting"
    echo "=================================================="
    echo ""
}

check_prerequisites() {
    log "Checking system prerequisites..."
    
    # Check Node.js
    if ! command -v node &> /dev/null; then
        error "Node.js is not installed. Please install Node.js 18+ first."
        exit 1
    fi
    
    local node_version=$(node --version | sed 's/v//' | cut -d. -f1)
    if [ "$node_version" -lt 18 ]; then
        error "Node.js version 18+ required. Current version: $(node --version)"
        exit 1
    fi
    
    # Check npm
    if ! command -v npm &> /dev/null; then
        error "npm is not installed"
        exit 1
    fi
    
    # Check Docker (optional but recommended)
    if ! command -v docker &> /dev/null; then
        warn "Docker not found - container deployment will not be available"
    else
        success "Docker found - container deployment available"
    fi
    
    # Check git
    if ! command -v git &> /dev/null; then
        error "Git is not installed"
        exit 1
    fi
    
    success "Prerequisites check passed"
}

setup_environment() {
    log "Setting up environment configuration..."
    
    local team_member=${1:-"$(whoami)"}
    local machine_id="$(hostname)-${team_member}"
    
    # Copy environment template
    if [ ! -f ".env.local" ]; then
        cp ".env.template" ".env.local"
        
        # Customize for this team member
        sed -i.bak "s/MACHINE_ID=.*/MACHINE_ID=${machine_id}/" ".env.local"
        sed -i.bak "s/change_this_secure_password_123/dolon_$(openssl rand -hex 8)/" ".env.local"
        sed -i.bak "s/change_this_session_secret_123/session_$(openssl rand -hex 16)/" ".env.local"
        sed -i.bak "s/generate_secure_token_here/token_$(openssl rand -hex 12)/" ".env.local"
        
        # Clean up backup file
        rm ".env.local.bak" 2>/dev/null || true
        
        success "Environment configuration created: .env.local"
        warn "Please review and update .env.local with your specific settings"
    else
        warn ".env.local already exists - skipping environment setup"
    fi
}

install_dependencies() {
    log "Installing Node.js dependencies..."
    
    if [ -f "package.json" ]; then
        npm install
        success "Dependencies installed successfully"
    else
        error "package.json not found"
        exit 1
    fi
}

create_directories() {
    log "Creating necessary directories..."
    
    mkdir -p data/{iocs,victims,threat-actors,analytics}
    mkdir -p database/backups
    mkdir -p exports
    mkdir -p logs
    mkdir -p src/web/public
    
    success "Directory structure created"
}

setup_database() {
    log "Setting up database..."
    
    # Check if PostgreSQL is available
    if command -v psql &> /dev/null; then
        read -p "Do you want to set up a local PostgreSQL database? (y/n): " -n 1 -r
        echo
        if [[ $REPLY =~ ^[Yy]$ ]]; then
            # Load environment
            source .env.local
            
            # Create database if it doesn't exist
            createdb "$DB_NAME" 2>/dev/null || warn "Database may already exist"
            
            # Run migration
            npm run migrate 2>/dev/null && success "Database migration completed" || warn "Migration failed - will use JSON files"
        fi
    else
        warn "PostgreSQL not found - will use JSON file storage"
        success "JSON file storage will be used for data persistence"
    fi
}

sync_initial_data() {
    log "Syncing initial threat intelligence data..."
    
    # Try to pull latest data from git
    if git remote get-url origin &>/dev/null; then
        ./sync-dolon.sh pull 2>/dev/null && success "Initial data sync completed" || warn "Data sync failed - will start fresh"
    else
        warn "No git remote configured - will start with fresh data"
    fi
    
    # Initialize with some basic data collection
    log "Starting initial data collection..."
    npm run collect-iocs 2>/dev/null && success "Initial IoC collection completed" || warn "IoC collection failed"
}

run_tests() {
    log "Running system tests..."
    
    # Test basic functionality
    if [ -f "test-victims.js" ]; then
        node test-victims.js && success "Victim tracking test passed" || warn "Victim tracking test failed"
    fi
    
    # Test web server
    timeout 10s npm run dashboard &
    local server_pid=$!
    sleep 5
    
    if curl -s http://localhost:3000/api/dashboard/summary &>/dev/null; then
        success "Web dashboard test passed"
    else
        warn "Web dashboard test failed"
    fi
    
    kill $server_pid 2>/dev/null || true
}

show_completion_summary() {
    header "🎉 SETUP COMPLETED SUCCESSFULLY!"
    echo ""
    echo "Your Dolon Threat Intelligence Platform is ready!"
    echo ""
    echo "📋 QUICK START COMMANDS:"
    echo "├── Start web dashboard:    npm run dashboard"
    echo "├── Collect IoCs:          npm run collect-iocs"
    echo "├── Generate report:       npm run report"
    echo "├── Sync with team:        ./sync-dolon.sh"
    echo "└── Start monitoring:      npm start"
    echo ""
    echo "🌐 WEB ACCESS:"
    echo "└── Dashboard URL:         http://localhost:3000"
    echo ""
    echo "📁 KEY LOCATIONS:"
    echo "├── Configuration:         .env.local"
    echo "├── Data storage:          data/"
    echo "├── Exports:               exports/"
    echo "└── Database backups:      database/backups/"
    echo ""
    echo "📚 DOCUMENTATION:"
    echo "├── Multi-machine setup:   MULTI-MACHINE-REPLICATION.md"
    echo "├── Dashboard access:      DOLON-DASHBOARD-ACCESS.md"
    echo "└── Threat intelligence:   weekly-threat-summary-*.md"
    echo ""
    
    if [ -f ".env.local" ]; then
        local machine_id=$(grep "MACHINE_ID=" .env.local | cut -d'=' -f2)
        echo "🔧 YOUR CONFIGURATION:"
        echo "└── Machine ID:           $machine_id"
    fi
    
    echo ""
    echo "⚡ TO START IMMEDIATELY:"
    echo "   npm run dashboard"
    echo ""
    echo "🔄 TO SYNC WITH TEAM:"
    echo "   ./sync-dolon.sh"
    echo ""
    echo "Happy threat hunting! 🕵️‍♂️"
    echo ""
}

main() {
    local team_member=$1
    
    show_banner
    
    log "Starting Dolon team setup for: ${team_member:-$(whoami)}"
    
    check_prerequisites
    setup_environment "$team_member"
    install_dependencies
    create_directories
    setup_database
    sync_initial_data
    run_tests
    
    show_completion_summary
    
    success "Team setup completed successfully!"
}

# Handle command line arguments
if [ "$1" = "--help" ] || [ "$1" = "-h" ]; then
    echo "Usage: $0 [team-member-name]"
    echo ""
    echo "Sets up Dolon Threat Intelligence Platform for a new team member"
    echo ""
    echo "Options:"
    echo "  -h, --help    Show this help message"
    echo ""
    echo "Examples:"
    echo "  $0                    # Setup for current user"
    echo "  $0 john-doe          # Setup for team member john-doe"
    exit 0
fi

# Run main function
main "$@"