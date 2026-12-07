#pragma once
#include <stddef.h>
#include <stdint.h>

typedef struct TcStream TcStream;
typedef void (*tc_error_cb)(void *_Nonnull ctx, const char *_Nullable error);
typedef void (*tc_connect_cb)(void *_Nonnull ctx, const TcStream *_Nullable stream, const char *_Nullable error);
typedef void (*tc_data_cb)(void *_Nonnull ctx, const uint8_t *_Nullable data, size_t len, const char *_Nullable error);

char *_Nullable tc_start(const char *_Nonnull state_dir, const char *_Nonnull cache_dir);
void tc_stop(void);
char *_Nullable tc_status(void);
void tc_string_free(char *_Nullable s);
void tc_new_circuit(const char *_Nonnull app);

void tc_connect(const char *_Nonnull app, const char *_Nonnull host, uint16_t port, void *_Nonnull ctx, tc_connect_cb _Nonnull cb);
void tc_stream_read(const TcStream *_Nonnull stream, void *_Nonnull ctx, tc_data_cb _Nonnull cb);
void tc_stream_write(const TcStream *_Nonnull stream, const uint8_t *_Nonnull data, size_t len, void *_Nonnull ctx, tc_error_cb _Nonnull cb);
void tc_stream_close(const TcStream *_Nonnull stream);
void tc_stream_free(const TcStream *_Nonnull stream);

void tc_dns(const char *_Nonnull app, const uint8_t *_Nonnull query, size_t len, void *_Nonnull ctx, tc_data_cb _Nonnull cb);
