resource "aws_security_group" "oposite_lab" {
  name = "oposite-lab-open-ssh"

  ingress {
    description = "Intentionally unsafe test rule"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
