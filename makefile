# @Copyright (C) Eduardo Lemos Paschoalini
# Licensed by the MIT License.

# Adresses
SERVER_ADDR := 127.0.0.1:8069
CLIENT_ADDR := 127.0.0.1:8070

# Targets
.PHONY: client server

client:
	@cargo run --bin client -- -c $(CLIENT_ADDR) -s $(SERVER_ADDR)

server:
	@cargo run --bin server -- -a $(SERVER_ADDR) 

