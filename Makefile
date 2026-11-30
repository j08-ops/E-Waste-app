CC      = gcc
CFLAGS  = -std=c11 -D_POSIX_C_SOURCE=200809L -O2 -Wall -Wextra -Werror \
          -Wformat=2 -Wconversion -Wshadow -fstack-protector-strong \
          -D_FORTIFY_SOURCE=2 -fPIE -Iinclude
LDFLAGS = -pie -Wl,-z,relro,-z,now -lsqlite3 -lcrypto -lpthread -lm

ASAN_CFLAGS  = -std=c11 -D_POSIX_C_SOURCE=200809L -O1 -g \
               -fsanitize=address,undefined -fno-omit-frame-pointer \
               -Wall -Wextra -Werror -Iinclude
ASAN_LDFLAGS = -fsanitize=address,undefined -lsqlite3 -lcrypto -lpthread -lm

SRCS = src/main.c \
       src/server.c \
       src/db.c \
       src/auth.c \
       src/json.c \
       src/handlers_auth.c \
       src/handlers_pickup.c \
       src/handlers_payout.c \
       src/handlers_admin.c

OBJS = $(SRCS:.c=.o)
BIN  = ewaste-portal

.PHONY: all clean asan test

all: $(BIN)

$(BIN): $(OBJS)
	$(CC) $(OBJS) -o $@ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

asan:
	$(CC) $(ASAN_CFLAGS) $(SRCS) -o $(BIN)-asan $(ASAN_LDFLAGS)

test: $(BIN)
	bash tests/test_api.sh

clean:
	rm -f $(OBJS) $(BIN) $(BIN)-asan
