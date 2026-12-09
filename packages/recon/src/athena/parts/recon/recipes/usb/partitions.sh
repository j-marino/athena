# athena: title = Partition table
# athena: about = mmls reads the stick's partition table in userspace, without the kernel. Each partition's start sector is where the other recipes look. No table means one filesystem from the start.
# athena: when = any
# athena: needs = mmls
# athena: timeout = 30
# athena: category = forensics
mmls {file}
