// mechanims flips from one local single step to two-stage corss process setup
// TODO !!
/*
1ST
	event must belong to the target process
	and callback must be executable inside target process as well
	registration needs to happen inside the target process

2ND
	create event + write shellcode to executable memory
	and trigger event

	ASLR - resolve NTDLL for the remote process, not using
	our own function pointer 

3RD
	use one executing primtive to only run the stub
*/