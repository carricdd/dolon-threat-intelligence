#!/bin/bash

# 🔄 DOLON THREAT INTELLIGENCE SYNCHRONIZATION SCRIPT
# Syncs threat intelligence data across multiple machines
# Usage: ./sync-dolon.sh [push|pull|full]

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Load environment variables
if [ -f .env.local ]; then
    source .env.local
fi

# Configuration
MACHINE_ID=${MACHINE_ID:-"$(hostname)"}
SYNC_BRANCH=${GIT_SYNC_BRANCH:-"threat-intel-sync"}
BACKUP_DIR="database/backups"
EXPORTS_DIR="exports"
TIMESTAMP=$(date +%Y%m%d-%H%M%S)

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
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

check_prerequisites() {
    log "Checking prerequisites..."
    
    # Check if git is available
    if ! command -v git &> /dev/null; then
        error "Git is not installed"
        exit 1
    fi
    
    # Check if postgresql client is available
    if ! command -v pg_dump &> /dev/null; then
        warn "PostgreSQL client not found - database sync will be skipped"
    fi
    
    # Check if we're in a git repository
    if ! git rev-parse --git-dir > /dev/null 2>&1; then
        error "Not in a git repository"
        exit 1
    fi
    
    success "Prerequisites check passed"
}

create_database_backup() {
    log "Creating database backup..."
    
    if [ ! -z "$DB_PASSWORD" ] && command -v pg_dump &> /dev/null; then
        mkdir -p "$BACKUP_DIR"
        
        export PGPASSWORD="$DB_PASSWORD"
        local backup_file="$BACKUP_DIR/dolon-${MACHINE_ID}-${TIMESTAMP}.sql"
        
        pg_dump -h "${DB_HOST:-localhost}" \
                -p "${DB_PORT:-5432}" \
                -U "${DB_USER:-dolon}" \
                -d "${DB_NAME:-dolon_threat_intel}" \
                > "$backup_file"
        
        if [ $? -eq 0 ]; then
            success "Database backup created: $backup_file"
            
            # Compress the backup
            gzip "$backup_file"
            success "Backup compressed: ${backup_file}.gz"
        else
            warn "Database backup failed"
        fi
        
        unset PGPASSWORD
    else
        warn "Skipping database backup - credentials not available"
    fi
}

export_current_data() {
    log "Exporting current threat intelligence data..."
    
    mkdir -p "$EXPORTS_DIR"
    
    if [ -f "src/index.js" ]; then
        # Export IoCs
        npm run export-iocs -- --format json --output "$EXPORTS_DIR/iocs-${MACHINE_ID}-${TIMESTAMP}.json" 2>/dev/null || warn "IoC export failed"
        
        # Export victims data
        if [ -f "data/victims/victims.json" ]; then
            cp "data/victims/victims.json" "$EXPORTS_DIR/victims-${MACHINE_ID}-${TIMESTAMP}.json"
            success "Victims data exported"
        fi
        
        # Export threat actors
        if [ -f "data/threat-actors/actors.json" ]; then
            cp "data/threat-actors/actors.json" "$EXPORTS_DIR/actors-${MACHINE_ID}-${TIMESTAMP}.json"
            success "Threat actors data exported"
        fi
    fi
}

git_sync_push() {
    log "Pushing data to remote repository..."
    
    # Create sync branch if it doesn't exist
    git checkout -B "$SYNC_BRANCH" 2>/dev/null || git checkout "$SYNC_BRANCH"
    
    # Add all sync-related files
    git add "$BACKUP_DIR/" "$EXPORTS_DIR/" data/ logs/ 2>/dev/null || true
    
    # Create commit with machine info
    local commit_msg="Threat intel sync from ${MACHINE_ID} - $(date)"
    git commit -m "$commit_msg" 2>/dev/null || warn "No changes to commit"
    
    # Push to remote
    if git push origin "$SYNC_BRANCH"; then
        success "Data pushed to remote repository"
    else
        warn "Failed to push to remote repository"
    fi
}

git_sync_pull() {
    log "Pulling latest data from remote repository..."
    
    # Fetch latest changes
    git fetch origin "$SYNC_BRANCH" 2>/dev/null || warn "Failed to fetch from remote"
    
    # Merge changes from sync branch
    if git merge "origin/$SYNC_BRANCH" --no-edit 2>/dev/null; then
        success "Latest data pulled from remote repository"
    else
        warn "Failed to merge remote changes - may need manual resolution"
    fi
}

import_latest_data() {
    log "Importing latest threat intelligence data..."
    
    # Find the most recent exports
    if [ -d "$EXPORTS_DIR" ]; then
        local latest_iocs=$(ls -t "$EXPORTS_DIR"/iocs-*.json 2>/dev/null | head -n 1)
        local latest_victims=$(ls -t "$EXPORTS_DIR"/victims-*.json 2>/dev/null | head -n 1)
        local latest_actors=$(ls -t "$EXPORTS_DIR"/actors-*.json 2>/dev/null | head -n 1)
        
        # Import if we have Node.js environment running
        if [ -f "src/index.js" ] && command -v npm &> /dev/null; then
            # Import latest data through migration script
            if [ -f "src/database/migrator.js" ]; then
                npm run migrate 2>/dev/null || warn "Migration failed"
                success "Latest data imported via migration"
            fi
        fi
    fi
}

cleanup_old_backups() {
    log "Cleaning up old backups..."
    
    local retention_days=${BACKUP_RETENTION_DAYS:-30}
    
    if [ -d "$BACKUP_DIR" ]; then
        find "$BACKUP_DIR" -name "*.sql.gz" -mtime +${retention_days} -delete 2>/dev/null || true
        success "Old backups cleaned up (${retention_days}+ days)"
    fi
    
    if [ -d "$EXPORTS_DIR" ]; then
        find "$EXPORTS_DIR" -name "*.json" -mtime +${retention_days} -delete 2>/dev/null || true
        success "Old exports cleaned up (${retention_days}+ days)"
    fi
}

show_sync_status() {
    log "Dolon Synchronization Status:"
    echo "=================================="
    echo "Machine ID: $MACHINE_ID"
    echo "Sync Branch: $SYNC_BRANCH"
    echo "Last Sync: $TIMESTAMP"
    echo ""
    
    if [ -d "$BACKUP_DIR" ]; then
        local backup_count=$(ls -1 "$BACKUP_DIR"/*.sql.gz 2>/dev/null | wc -l)
        echo "Database Backups: $backup_count"
    fi
    
    if [ -d "$EXPORTS_DIR" ]; then
        local export_count=$(ls -1 "$EXPORTS_DIR"/*.json 2>/dev/null | wc -l)
        echo "Data Exports: $export_count"
    fi
    
    if command -v git &> /dev/null; then
        echo "Git Status:"
        git status --porcelain | head -n 5
    fi
    
    echo "=================================="
}

main() {
    local action=${1:-"full"}
    
    echo "🔄 Dolon Threat Intelligence Sync"
    echo "Action: $action"
    echo "Machine: $MACHINE_ID"
    echo "Timestamp: $TIMESTAMP"
    echo ""
    
    check_prerequisites
    
    case $action in
        "push")
            create_database_backup
            export_current_data
            git_sync_push
            cleanup_old_backups
            ;;
        "pull")
            git_sync_pull
            import_latest_data
            ;;
        "full"|*)
            # Full sync: backup, push, pull, import
            create_database_backup
            export_current_data
            git_sync_push
            git_sync_pull
            import_latest_data
            cleanup_old_backups
            ;;
    esac
    
    show_sync_status
    success "Dolon synchronization completed: $action"
}

# Run main function with all arguments
main "$@"