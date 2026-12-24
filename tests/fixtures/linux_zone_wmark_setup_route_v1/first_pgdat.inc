struct pglist_data *first_online_pgdat(void)
{
	return NODE_DATA(first_online_node);
}
