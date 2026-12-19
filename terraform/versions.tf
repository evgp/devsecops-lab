terraform {
  required_version = ">= 1.9"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {}
  # Never applied from this repo. CI only runs static analysis (Checkov),
  # which reads the HCL and needs no Azure credentials at all.
}
