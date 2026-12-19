# INTENTIONALLY INSECURE. This exists so Checkov has something to catch.
# Do NOT terraform apply it. Each problem is marked with a "BAD:" comment and
# the README explains the fix.

resource "azurerm_resource_group" "lab" {
  name     = "${var.name_prefix}-rg"
  location = var.location
}

resource "azurerm_storage_account" "public" {
  name                     = "${var.name_prefix}publicsa"
  resource_group_name      = azurerm_resource_group.lab.name
  location                 = azurerm_resource_group.lab.location
  account_tier             = "Standard"
  account_replication_type = "LRS" # BAD: no geo-redundancy (CKV_AZURE_206)

  # BAD: lets containers be set to anonymous (public) read access (CKV_AZURE_190, CKV2_AZURE_47).
  allow_nested_items_to_be_public = true

  # BAD: reachable from the whole internet, no private endpoint (CKV_AZURE_59, CKV2_AZURE_33).
  public_network_access_enabled = true

  # BAD: account keys (shared key auth) still allowed, so a leaked key = full access (CKV2_AZURE_40).
  shared_access_key_enabled = true

  network_rules {
    default_action = "Allow" # BAD: should be "Deny" plus allow-listed IPs/subnets (CKV_AZURE_35)
  }
}

resource "azurerm_storage_container" "public" {
  name                  = "public-data"
  storage_account_id    = azurerm_storage_account.public.id
  container_access_type = "blob" # BAD: anyone with the URL can read every blob (CKV_AZURE_34)
}
