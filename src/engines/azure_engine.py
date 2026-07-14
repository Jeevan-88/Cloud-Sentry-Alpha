import logging
from azure.mgmt.network import NetworkManagementClient
from azure.identity import DefaultAzureCredential
from azure.mgmt.sql import SqlManagementClient
from src.config import AZURE_SUBSCRIPTION_ID

logger = logging.getLogger(__name__)

def audit_azure_storage(findings_queue):
    """Placeholder for Azure Storage Audit."""
    logger.info("Starting Azure Storage audit... (Auth pending)")
    
    pass

def audit_azure_nsg(findings_queue):
    """Audits Azure NSGs for wide-open management ports."""
    logger.info("Starting Azure NSG audit...")
    try:
        credential = DefaultAzureCredential()
        
        network_client = NetworkManagementClient(credential, AZURE_SUBSCRIPTION_ID)
        
        
        nsgs = network_client.network_security_groups.list_all()
        for nsg in nsgs:
            for rule in nsg.security_rules:
                
                if rule.access == "Allow" and rule.direction == "Inbound":
                    if rule.source_address_prefix == "*" and (rule.destination_port_range in ["22", "3389", "*"]):
                        msg = f"AZURE: NSG {nsg.name} Rule {rule.name} is PUBLICly exposed!"
                        findings_queue.put({"check_id": "AZURE_NSG_OPEN_INBOUND", "resource": f"{nsg.name} / {rule.name}"})
    except Exception as e:
        logger.error(f"Azure NSG Audit Failed: {str(e)}")

def audit_azure_sql_firewall(findings_list):
    """Audits Azure SQL Firewall for overly permissive rules."""
    logger.info("Starting Azure SQL audit...")
    try:
        credential = DefaultAzureCredential()
        client = SqlManagementClient(credential, AZURE_SUBSCRIPTION_ID)
        
       
        servers = client.servers.list()
        for server in servers:
            rules = client.firewall_rules.list_by_server(server.resource_group, server.name)
            for rule in rules:
                if rule.start_ip_address == "0.0.0.0":
                    msg = f"AZURE_SQL: Server {server.name} allows ALL Azure traffic!"
                    findings_list.put({"check_id": "AZURE_SQL_FIREWALL_OPEN", "resource": server.name})
    except Exception as e:
        logger.error(f"Azure SQL Audit Failed: {str(e)}")