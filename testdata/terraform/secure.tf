resource "aws_security_group" "restricted_ssh" {
  name        = "allow_vpn_ssh"
  description = "Restricted SSH access"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.1.0/24"]
  }
}

resource "aws_s3_bucket" "secure_bucket" {
  bucket = "nimbusfort-secure-demo-bucket"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "secure_bucket_enc" {
  bucket = aws_s3_bucket.secure_bucket.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
