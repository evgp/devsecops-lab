variable "location" {
  description = "Azure region"
  type        = string
  default     = "westeurope"
}

variable "name_prefix" {
  description = "Short prefix for resource names (storage account names: 3-24 lowercase letters/digits)"
  type        = string
  default     = "dsolab"
}
