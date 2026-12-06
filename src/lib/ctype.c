/*
 * Legacy ctype globals.  Modern code uses __ctype_b_loc etc. (musl
 * provides those); very old binaries reference the pointer variables.
 */
#include "g2m.h"

#include <ctype.h>

extern const unsigned short **__ctype_b_loc(void);
extern const int **__ctype_tolower_loc(void);
extern const int **__ctype_toupper_loc(void);

G2M_EXPORT const unsigned short int *__ctype_b;
G2M_EXPORT const int *__ctype_tolower;
G2M_EXPORT const int *__ctype_toupper;

static void g2m_ctype_init(void) __attribute__((constructor));

static void g2m_ctype_init(void)
{
	__ctype_b = *__ctype_b_loc();
	__ctype_tolower = *__ctype_tolower_loc();
	__ctype_toupper = *__ctype_toupper_loc();
}
