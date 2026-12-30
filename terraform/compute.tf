data "aws_ssm_parameter" "ubuntu_ami" {
  name = var.ubuntu_ami_ssm_parameter
}

# Everything the lab host needs is injected through cloud-init:
#   - bootstrap.sh  : installs SSM agent, internal PKI, mock PiKVM, CloudWatch agent
#   - mock_pikvm.py : mTLS-protected mock IP-KVM appliance API
#   - systemd unit  : hardened service definition
#   - gen-pki.sh    : OpenSSL internal CA + mTLS certs
#   - cw config     : ships /var/log/oob/*.log to /aws/oob/lab-host
locals {
  cloud_config = {
    write_files = [
      {
        path        = "/opt/oob/bootstrap.sh"
        owner       = "root:root"
        permissions = "0755"
        content     = file("${path.module}/../lab/bootstrap.sh")
      },
      {
        path        = "/opt/oob/mock-pikvm/mock_pikvm.py"
        owner       = "root:root"
        permissions = "0755"
        content     = file("${path.module}/../lab/mock-pikvm/mock_pikvm.py")
      },
      {
        path        = "/opt/oob/mock-pikvm/mock-pikvm.service"
        owner       = "root:root"
        permissions = "0644"
        content     = file("${path.module}/../lab/mock-pikvm/mock-pikvm.service")
      },
      {
        path        = "/opt/oob/pki/gen-pki.sh"
        owner       = "root:root"
        permissions = "0755"
        content     = file("${path.module}/../lab/pki/gen-pki.sh")
      },
      {
        path        = "/opt/oob/cloudwatch-agent/config.json"
        owner       = "root:root"
        permissions = "0644"
        content     = file("${path.module}/../lab/cloudwatch-agent/config.json")
      },
    ]

    runcmd = [
      ["bash", "/opt/oob/bootstrap.sh"],
    ]
  }
}

data "cloudinit_config" "lab_host" {
  gzip          = true
  base64_encode = true

  part {
    content_type = "text/cloud-config"
    filename     = "cloud-config.yaml"
    content      = "#cloud-config\n${yamlencode(local.cloud_config)}"
  }
}

resource "aws_instance" "lab_host" {
  ami                    = data.aws_ssm_parameter.ubuntu_ami.value
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.lab_host.id]
  iam_instance_profile   = aws_iam_instance_profile.lab_host.name
  user_data_base64       = data.cloudinit_config.lab_host.rendered

  # IMDSv2 required: blocks SSRF-style credential theft over IMDSv1.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    volume_size           = var.root_volume_size_gb
    volume_type           = "gp3"
    encrypted             = true
    delete_on_termination = true
  }

  tags = {
    Name = local.instance_name
  }

  depends_on = [
    aws_cloudwatch_log_group.lab_host,
    aws_cloudwatch_log_group.ssm_sessions,
    aws_iam_role_policy.lab_host_inline,
  ]
}
