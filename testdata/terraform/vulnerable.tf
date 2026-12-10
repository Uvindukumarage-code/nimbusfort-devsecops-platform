resource "aws_security_group" "open_ssh" {
  name        = "allow_all_ssh"
  description = "Insecure SSH access from anywhere"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "unencrypted_bucket" {
  bucket = "nimbusfort-insecure-demo-bucket"
}
