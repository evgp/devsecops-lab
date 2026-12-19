output "public_blob_endpoint" {
  description = "Anyone on the internet could read blobs under this URL if this were applied."
  value       = azurerm_storage_account.public.primary_blob_endpoint
}
