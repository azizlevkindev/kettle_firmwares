CC = gcc
CFLAGS = -Wall -Wextra -O2 -std=c99
TARGET = firmware10
SRCDIR = src
SOURCES = $(SRCDIR)/main.c $(SRCDIR)/crypto_module.c $(SRCDIR)/kettle_control.c
OBJECTS = $(SOURCES:.c=.o)

all: $(TARGET)

$(TARGET): $(OBJECTS)
	$(CC) $(OBJECTS) -o $(TARGET)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJECTS) $(TARGET)

.PHONY: all clean
