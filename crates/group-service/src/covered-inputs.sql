SELECT input_revision,input_cut FROM mdm_group.groups WHERE tenant_id=$1::uuid AND id=$2
