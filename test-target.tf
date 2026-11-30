# Demo pentest target: the course's deliberately vulnerable API (pentest/test-target.js) on a
# small EC2 instance. It needs a public address, because the SSRF guard refuses private ones.
# Only the NAT gateway's IP (that is, our pentest Lambda) may reach it, never the internet.
data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_security_group" "test_target" {
  name        = "${local.name}-test-target-sg"
  description = "Demo target: HTTP from the NAT gateway only"
  vpc_id      = aws_vpc.main.id

  # no NAT (enable_nat = false) means no pentest traffic, so no rule
  dynamic "ingress" {
    for_each = aws_eip.nat[*].public_ip
    content {
      description = "HTTP from the pentest Lambda, through the NAT"
      from_port   = 80
      to_port     = 80
      protocol    = "tcp"
      cidr_blocks = ["${ingress.value}/32"]
    }
  }

  egress {
    description = "Installs Node and express at boot"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${local.name}-test-target-sg" }
}

resource "aws_instance" "test_target" {
  ami                    = data.aws_ssm_parameter.al2023.value
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.test_target.id]

  user_data = templatefile("${path.module}/pentest/test-target-setup.sh", {
    app = base64encode(file("${path.module}/pentest/test-target.js"))
  })
  user_data_replace_on_change = true

  # IMDSv2 only, so even this box's metadata can't be read with a plain GET
  metadata_options {
    http_tokens = "required"
  }

  tags = { Name = "${local.name}-test-target" }
}

output "test_target_url" {
  value = "http://${aws_instance.test_target.public_ip}"
}
