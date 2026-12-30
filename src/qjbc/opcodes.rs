//! QuickJS (BC_VERSION = 12) built-in atom table (211 entries) and 244-opcode runtime specification table.

pub const BUILTIN_ATOMS: [&str; 211] = [
    "",
    "null",
    "false",
    "true",
    "if",
    "else",
    "return",
    "var",
    "this",
    "delete",
    "void",
    "typeof",
    "new",
    "in",
    "instanceof",
    "do",
    "while",
    "for",
    "break",
    "continue",
    "switch",
    "case",
    "default",
    "throw",
    "try",
    "catch",
    "finally",
    "function",
    "debugger",
    "with",
    "class",
    "const",
    "enum",
    "export",
    "extends",
    "import",
    "super",
    "implements",
    "interface",
    "let",
    "package",
    "private",
    "protected",
    "public",
    "static",
    "yield",
    "await",
    "__id",
    "",
    "length",
    "fileName",
    "lineNumber",
    "message",
    "errors",
    "stack",
    "name",
    "toString",
    "toLocaleString",
    "valueOf",
    "eval",
    "prototype",
    "constructor",
    "configurable",
    "writable",
    "enumerable",
    "value",
    "get",
    "set",
    "of",
    "__proto__",
    "undefined",
    "number",
    "boolean",
    "string",
    "object",
    "symbol",
    "integer",
    "unknown",
    "arguments",
    "callee",
    "caller",
    "<eval>",
    "<ret>",
    "<var>",
    "<arg_var>",
    "<with>",
    "lastIndex",
    "target",
    "index",
    "input",
    "defineProperties",
    "apply",
    "join",
    "concat",
    "split",
    "construct",
    "getPrototypeOf",
    "setPrototypeOf",
    "isExtensible",
    "preventExtensions",
    "has",
    "deleteProperty",
    "defineProperty",
    "getOwnPropertyDescriptor",
    "ownKeys",
    "add",
    "done",
    "next",
    "values",
    "source",
    "flags",
    "global",
    "unicode",
    "raw",
    "new.target",
    "this.active_func",
    "<home_object>",
    "<computed_field>",
    "<static_computed_field>",
    "<class_fields_init>",
    "<brand>",
    "#constructor",
    "as",
    "from",
    "meta",
    "*default*",
    "*",
    "Module",
    "then",
    "resolve",
    "reject",
    "promise",
    "proxy",
    "revoke",
    "async",
    "exec",
    "groups",
    "status",
    "reason",
    "globalThis",
    "not-equal",
    "timed-out",
    "ok",
    "toJSON",
    "Object",
    "Array",
    "Error",
    "Number",
    "String",
    "Boolean",
    "Symbol",
    "Arguments",
    "Math",
    "JSON",
    "Date",
    "Function",
    "GeneratorFunction",
    "ForInIterator",
    "RegExp",
    "ArrayBuffer",
    "SharedArrayBuffer",
    "Uint8ClampedArray",
    "Int8Array",
    "Uint8Array",
    "Int16Array",
    "Uint16Array",
    "Int32Array",
    "Uint32Array",
    "Float32Array",
    "Float64Array",
    "DataView",
    "Map",
    "Set",
    "WeakMap",
    "WeakSet",
    "Map Iterator",
    "Set Iterator",
    "Array Iterator",
    "String Iterator",
    "RegExp String Iterator",
    "Generator",
    "Proxy",
    "Promise",
    "PromiseResolveFunction",
    "PromiseRejectFunction",
    "AsyncFunction",
    "AsyncFunctionResolve",
    "AsyncFunctionReject",
    "AsyncGeneratorFunction",
    "AsyncGenerator",
    "EvalError",
    "RangeError",
    "ReferenceError",
    "SyntaxError",
    "TypeError",
    "URIError",
    "InternalError",
    "<private_brand>",
    "Symbol.toPrimitive",
    "Symbol.iterator",
    "Symbol.match",
    "Symbol.matchAll",
    "Symbol.replace",
    "Symbol.search",
    "Symbol.split",
    "Symbol.toStringTag",
    "Symbol.isConcatSpreadable",
    "Symbol.hasInstance",
    "Symbol.species",
    "Symbol.unscopables",
    "Symbol.asyncIterator",
];

#[derive(Clone, Copy)]
pub struct OpSpec {
    pub size: u8,
    pub n_pop: u8,
    pub n_push: u8,
    pub fmt: u8,
    pub name: &'static str,
}

/// Complete 244-entry runtime opcode table (`0x00..=0xf3`) verified with 0 bad instructions across
/// all 5,526 functions / 192,328 instructions in `MSDKPIX*`.
pub const RT_OPCODES: [OpSpec; 244] = [
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 0,
        fmt: 0,
        name: "invalid",
    }, // 0x00 (0)
    OpSpec {
        size: 5,
        n_pop: 0,
        n_push: 1,
        fmt: 20,
        name: "push_i32",
    }, // 0x01 (1)
    OpSpec {
        size: 5,
        n_pop: 0,
        n_push: 1,
        fmt: 21,
        name: "push_const",
    }, // 0x02 (2)
    OpSpec {
        size: 5,
        n_pop: 0,
        n_push: 1,
        fmt: 21,
        name: "fclosure",
    }, // 0x03 (3)
    OpSpec {
        size: 5,
        n_pop: 0,
        n_push: 1,
        fmt: 23,
        name: "push_atom_value",
    }, // 0x04 (4)
    OpSpec {
        size: 5,
        n_pop: 0,
        n_push: 1,
        fmt: 23,
        name: "private_symbol",
    }, // 0x05 (5)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 0,
        name: "undefined",
    }, // 0x06 (6)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 0,
        name: "null",
    }, // 0x07 (7)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 0,
        name: "push_this",
    }, // 0x08 (8)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 0,
        name: "push_false",
    }, // 0x09 (9)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 0,
        name: "push_true",
    }, // 0x0a (10)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 0,
        name: "object",
    }, // 0x0b (11)
    OpSpec {
        size: 2,
        n_pop: 0,
        n_push: 1,
        fmt: 5,
        name: "special_object",
    }, // 0x0c (12)
    OpSpec {
        size: 3,
        n_pop: 0,
        n_push: 1,
        fmt: 10,
        name: "rest",
    }, // 0x0d (13)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 0,
        fmt: 0,
        name: "drop",
    }, // 0x0e (14)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "nip",
    }, // 0x0f (15)
    OpSpec {
        size: 1,
        n_pop: 3,
        n_push: 2,
        fmt: 0,
        name: "nip1",
    }, // 0x10 (16)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 2,
        fmt: 0,
        name: "dup",
    }, // 0x11 (17)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 3,
        fmt: 0,
        name: "dup1",
    }, // 0x12 (18)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 4,
        fmt: 0,
        name: "dup2",
    }, // 0x13 (19)
    OpSpec {
        size: 1,
        n_pop: 3,
        n_push: 6,
        fmt: 0,
        name: "dup3",
    }, // 0x14 (20)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 3,
        fmt: 0,
        name: "insert2",
    }, // 0x15 (21)
    OpSpec {
        size: 1,
        n_pop: 3,
        n_push: 4,
        fmt: 0,
        name: "insert3",
    }, // 0x16 (22)
    OpSpec {
        size: 1,
        n_pop: 4,
        n_push: 5,
        fmt: 0,
        name: "insert4",
    }, // 0x17 (23)
    OpSpec {
        size: 1,
        n_pop: 3,
        n_push: 3,
        fmt: 0,
        name: "perm3",
    }, // 0x18 (24)
    OpSpec {
        size: 1,
        n_pop: 4,
        n_push: 4,
        fmt: 0,
        name: "perm4",
    }, // 0x19 (25)
    OpSpec {
        size: 1,
        n_pop: 5,
        n_push: 5,
        fmt: 0,
        name: "perm5",
    }, // 0x1a (26)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 2,
        fmt: 0,
        name: "swap",
    }, // 0x1b (27)
    OpSpec {
        size: 1,
        n_pop: 4,
        n_push: 4,
        fmt: 0,
        name: "swap2",
    }, // 0x1c (28)
    OpSpec {
        size: 1,
        n_pop: 3,
        n_push: 3,
        fmt: 0,
        name: "rot3l",
    }, // 0x1d (29)
    OpSpec {
        size: 1,
        n_pop: 3,
        n_push: 3,
        fmt: 0,
        name: "rot3r",
    }, // 0x1e (30)
    OpSpec {
        size: 1,
        n_pop: 4,
        n_push: 4,
        fmt: 0,
        name: "rot4l",
    }, // 0x1f (31)
    OpSpec {
        size: 1,
        n_pop: 5,
        n_push: 5,
        fmt: 0,
        name: "rot5l",
    }, // 0x20 (32)
    OpSpec {
        size: 3,
        n_pop: 2,
        n_push: 1,
        fmt: 13,
        name: "call_constructor",
    }, // 0x21 (33)
    OpSpec {
        size: 3,
        n_pop: 1,
        n_push: 1,
        fmt: 13,
        name: "call",
    }, // 0x22 (34)
    OpSpec {
        size: 3,
        n_pop: 1,
        n_push: 0,
        fmt: 13,
        name: "tail_call",
    }, // 0x23 (35)
    OpSpec {
        size: 3,
        n_pop: 2,
        n_push: 1,
        fmt: 13,
        name: "call_method",
    }, // 0x24 (36)
    OpSpec {
        size: 3,
        n_pop: 2,
        n_push: 0,
        fmt: 13,
        name: "tail_call_method",
    }, // 0x25 (37)
    OpSpec {
        size: 3,
        n_pop: 0,
        n_push: 1,
        fmt: 13,
        name: "array_from",
    }, // 0x26 (38)
    OpSpec {
        size: 3,
        n_pop: 3,
        n_push: 1,
        fmt: 10,
        name: "apply",
    }, // 0x27 (39)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 0,
        fmt: 0,
        name: "return",
    }, // 0x28 (40)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 0,
        fmt: 0,
        name: "return_undef",
    }, // 0x29 (41)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 2,
        fmt: 0,
        name: "check_ctor_return",
    }, // 0x2a (42)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 0,
        fmt: 0,
        name: "check_ctor",
    }, // 0x2b (43)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 2,
        fmt: 0,
        name: "check_brand",
    }, // 0x2c (44)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 0,
        fmt: 0,
        name: "add_brand",
    }, // 0x2d (45)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 0,
        fmt: 0,
        name: "return_async",
    }, // 0x2e (46)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 0,
        fmt: 0,
        name: "throw",
    }, // 0x2f (47)
    OpSpec {
        size: 6,
        n_pop: 0,
        n_push: 0,
        fmt: 24,
        name: "throw_error",
    }, // 0x30 (48)
    OpSpec {
        size: 5,
        n_pop: 1,
        n_push: 1,
        fmt: 15,
        name: "eval",
    }, // 0x31 (49)
    OpSpec {
        size: 3,
        n_pop: 2,
        n_push: 1,
        fmt: 10,
        name: "apply_eval",
    }, // 0x32 (50)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "regexp",
    }, // 0x33 (51)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "get_super",
    }, // 0x34 (52)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "import",
    }, // 0x35 (53)
    OpSpec {
        size: 5,
        n_pop: 0,
        n_push: 1,
        fmt: 23,
        name: "check_var",
    }, // 0x36 (54)
    OpSpec {
        size: 5,
        n_pop: 0,
        n_push: 1,
        fmt: 23,
        name: "get_var_undef",
    }, // 0x37 (55)
    OpSpec {
        size: 5,
        n_pop: 0,
        n_push: 1,
        fmt: 23,
        name: "get_var",
    }, // 0x38 (56)
    OpSpec {
        size: 5,
        n_pop: 1,
        n_push: 0,
        fmt: 23,
        name: "put_var",
    }, // 0x39 (57)
    OpSpec {
        size: 5,
        n_pop: 1,
        n_push: 0,
        fmt: 23,
        name: "put_var_init",
    }, // 0x3a (58)
    OpSpec {
        size: 5,
        n_pop: 2,
        n_push: 0,
        fmt: 23,
        name: "put_var_strict",
    }, // 0x3b (59)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 3,
        fmt: 0,
        name: "get_ref_value",
    }, // 0x3c (60)
    OpSpec {
        size: 1,
        n_pop: 3,
        n_push: 0,
        fmt: 0,
        name: "put_ref_value",
    }, // 0x3d (61)
    OpSpec {
        size: 6,
        n_pop: 0,
        n_push: 0,
        fmt: 24,
        name: "define_var",
    }, // 0x3e (62)
    OpSpec {
        size: 6,
        n_pop: 0,
        n_push: 0,
        fmt: 24,
        name: "check_define_var",
    }, // 0x3f (63)
    OpSpec {
        size: 6,
        n_pop: 1,
        n_push: 0,
        fmt: 24,
        name: "define_func",
    }, // 0x40 (64)
    OpSpec {
        size: 5,
        n_pop: 1,
        n_push: 1,
        fmt: 23,
        name: "get_field",
    }, // 0x41 (65)
    OpSpec {
        size: 5,
        n_pop: 1,
        n_push: 2,
        fmt: 23,
        name: "get_field2",
    }, // 0x42 (66)
    OpSpec {
        size: 5,
        n_pop: 2,
        n_push: 0,
        fmt: 23,
        name: "put_field",
    }, // 0x43 (67)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "get_private_field",
    }, // 0x44 (68)
    OpSpec {
        size: 1,
        n_pop: 3,
        n_push: 0,
        fmt: 0,
        name: "put_private_field",
    }, // 0x45 (69)
    OpSpec {
        size: 1,
        n_pop: 3,
        n_push: 1,
        fmt: 0,
        name: "define_private_field",
    }, // 0x46 (70)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "get_array_el",
    }, // 0x47 (71)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 2,
        fmt: 0,
        name: "get_array_el2",
    }, // 0x48 (72)
    OpSpec {
        size: 1,
        n_pop: 3,
        n_push: 0,
        fmt: 0,
        name: "put_array_el",
    }, // 0x49 (73)
    OpSpec {
        size: 1,
        n_pop: 3,
        n_push: 1,
        fmt: 0,
        name: "get_super_value",
    }, // 0x4a (74)
    OpSpec {
        size: 1,
        n_pop: 4,
        n_push: 0,
        fmt: 0,
        name: "put_super_value",
    }, // 0x4b (75)
    OpSpec {
        size: 5,
        n_pop: 2,
        n_push: 1,
        fmt: 23,
        name: "define_field",
    }, // 0x4c (76)
    OpSpec {
        size: 5,
        n_pop: 1,
        n_push: 1,
        fmt: 23,
        name: "set_name",
    }, // 0x4d (77)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 2,
        fmt: 0,
        name: "set_name_computed",
    }, // 0x4e (78)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "set_proto",
    }, // 0x4f (79)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 2,
        fmt: 0,
        name: "set_home_object",
    }, // 0x50 (80)
    OpSpec {
        size: 1,
        n_pop: 3,
        n_push: 2,
        fmt: 0,
        name: "define_array_el",
    }, // 0x51 (81)
    OpSpec {
        size: 1,
        n_pop: 3,
        n_push: 2,
        fmt: 0,
        name: "append",
    }, // 0x52 (82)
    OpSpec {
        size: 2,
        n_pop: 3,
        n_push: 3,
        fmt: 5,
        name: "copy_data_properties",
    }, // 0x53 (83)
    OpSpec {
        size: 6,
        n_pop: 2,
        n_push: 1,
        fmt: 24,
        name: "define_method",
    }, // 0x54 (84)
    OpSpec {
        size: 2,
        n_pop: 3,
        n_push: 1,
        fmt: 5,
        name: "define_method_computed",
    }, // 0x55 (85)
    OpSpec {
        size: 6,
        n_pop: 2,
        n_push: 2,
        fmt: 24,
        name: "define_class",
    }, // 0x56 (86)
    OpSpec {
        size: 6,
        n_pop: 3,
        n_push: 3,
        fmt: 24,
        name: "define_class_computed",
    }, // 0x57 (87)
    OpSpec {
        size: 3,
        n_pop: 0,
        n_push: 1,
        fmt: 16,
        name: "get_loc",
    }, // 0x58 (88)
    OpSpec {
        size: 3,
        n_pop: 1,
        n_push: 0,
        fmt: 16,
        name: "put_loc",
    }, // 0x59 (89)
    OpSpec {
        size: 3,
        n_pop: 1,
        n_push: 1,
        fmt: 16,
        name: "set_loc",
    }, // 0x5a (90)
    OpSpec {
        size: 3,
        n_pop: 0,
        n_push: 1,
        fmt: 17,
        name: "get_arg",
    }, // 0x5b (91)
    OpSpec {
        size: 3,
        n_pop: 1,
        n_push: 0,
        fmt: 17,
        name: "put_arg",
    }, // 0x5c (92)
    OpSpec {
        size: 3,
        n_pop: 1,
        n_push: 1,
        fmt: 17,
        name: "set_arg",
    }, // 0x5d (93)
    OpSpec {
        size: 3,
        n_pop: 0,
        n_push: 1,
        fmt: 18,
        name: "get_var_ref",
    }, // 0x5e (94)
    OpSpec {
        size: 3,
        n_pop: 1,
        n_push: 0,
        fmt: 18,
        name: "put_var_ref",
    }, // 0x5f (95)
    OpSpec {
        size: 3,
        n_pop: 1,
        n_push: 1,
        fmt: 18,
        name: "set_var_ref",
    }, // 0x60 (96)
    OpSpec {
        size: 3,
        n_pop: 0,
        n_push: 0,
        fmt: 16,
        name: "set_loc_uninitialized",
    }, // 0x61 (97)
    OpSpec {
        size: 3,
        n_pop: 0,
        n_push: 1,
        fmt: 16,
        name: "get_loc_check",
    }, // 0x62 (98)
    OpSpec {
        size: 3,
        n_pop: 1,
        n_push: 0,
        fmt: 16,
        name: "put_loc_check",
    }, // 0x63 (99)
    OpSpec {
        size: 3,
        n_pop: 1,
        n_push: 0,
        fmt: 16,
        name: "put_loc_check_init",
    }, // 0x64 (100)
    OpSpec {
        size: 3,
        n_pop: 0,
        n_push: 1,
        fmt: 18,
        name: "get_var_ref_check",
    }, // 0x65 (101)
    OpSpec {
        size: 3,
        n_pop: 1,
        n_push: 0,
        fmt: 18,
        name: "put_var_ref_check",
    }, // 0x66 (102)
    OpSpec {
        size: 3,
        n_pop: 1,
        n_push: 0,
        fmt: 18,
        name: "put_var_ref_check_init",
    }, // 0x67 (103)
    OpSpec {
        size: 3,
        n_pop: 0,
        n_push: 0,
        fmt: 16,
        name: "close_loc",
    }, // 0x68 (104)
    OpSpec {
        size: 5,
        n_pop: 1,
        n_push: 0,
        fmt: 22,
        name: "if_false",
    }, // 0x69 (105)
    OpSpec {
        size: 5,
        n_pop: 1,
        n_push: 0,
        fmt: 22,
        name: "if_true",
    }, // 0x6a (106)
    OpSpec {
        size: 5,
        n_pop: 0,
        n_push: 0,
        fmt: 22,
        name: "goto",
    }, // 0x6b (107)
    OpSpec {
        size: 5,
        n_pop: 0,
        n_push: 1,
        fmt: 22,
        name: "catch",
    }, // 0x6c (108)
    OpSpec {
        size: 5,
        n_pop: 0,
        n_push: 0,
        fmt: 22,
        name: "gosub",
    }, // 0x6d (109)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 0,
        fmt: 0,
        name: "ret",
    }, // 0x6e (110)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "nip_catch",
    }, // 0x6f (111)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "to_object",
    }, // 0x70 (112)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 2,
        fmt: 0,
        name: "to_propkey2",
    }, // 0x71 (113)
    OpSpec {
        size: 10,
        n_pop: 1,
        n_push: 0,
        fmt: 26,
        name: "with_get_var",
    }, // 0x72 (114)
    OpSpec {
        size: 10,
        n_pop: 2,
        n_push: 1,
        fmt: 26,
        name: "with_put_var",
    }, // 0x73 (115)
    OpSpec {
        size: 10,
        n_pop: 1,
        n_push: 0,
        fmt: 26,
        name: "with_delete_var",
    }, // 0x74 (116)
    OpSpec {
        size: 10,
        n_pop: 1,
        n_push: 0,
        fmt: 26,
        name: "with_make_ref",
    }, // 0x75 (117)
    OpSpec {
        size: 10,
        n_pop: 1,
        n_push: 0,
        fmt: 26,
        name: "with_get_ref",
    }, // 0x76 (118)
    OpSpec {
        size: 10,
        n_pop: 1,
        n_push: 0,
        fmt: 26,
        name: "with_get_ref_undef",
    }, // 0x77 (119)
    OpSpec {
        size: 7,
        n_pop: 0,
        n_push: 2,
        fmt: 25,
        name: "make_loc_ref",
    }, // 0x78 (120)
    OpSpec {
        size: 7,
        n_pop: 0,
        n_push: 2,
        fmt: 25,
        name: "make_arg_ref",
    }, // 0x79 (121)
    OpSpec {
        size: 7,
        n_pop: 0,
        n_push: 2,
        fmt: 25,
        name: "make_var_ref_ref",
    }, // 0x7a (122)
    OpSpec {
        size: 5,
        n_pop: 0,
        n_push: 2,
        fmt: 23,
        name: "make_var_ref",
    }, // 0x7b (123)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "for_in_start",
    }, // 0x7c (124)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 3,
        fmt: 0,
        name: "for_of_start",
    }, // 0x7d (125)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 3,
        fmt: 0,
        name: "for_await_of_start",
    }, // 0x7e (126)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 3,
        fmt: 0,
        name: "for_in_next",
    }, // 0x7f (127)
    OpSpec {
        size: 2,
        n_pop: 3,
        n_push: 5,
        fmt: 5,
        name: "for_of_next",
    }, // 0x80 (128)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "iterator_check_object",
    }, // 0x81 (129)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 2,
        fmt: 0,
        name: "iterator_get_value_done",
    }, // 0x82 (130)
    OpSpec {
        size: 1,
        n_pop: 3,
        n_push: 0,
        fmt: 0,
        name: "iterator_close",
    }, // 0x83 (131)
    OpSpec {
        size: 1,
        n_pop: 4,
        n_push: 4,
        fmt: 0,
        name: "iterator_next",
    }, // 0x84 (132)
    OpSpec {
        size: 1,
        n_pop: 4,
        n_push: 4,
        fmt: 0,
        name: "iterator_close_return",
    }, // 0x85 (133)
    OpSpec {
        size: 2,
        n_pop: 4,
        n_push: 5,
        fmt: 5,
        name: "iterator_call",
    }, // 0x86 (134)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 0,
        fmt: 0,
        name: "initial_yield",
    }, // 0x87 (135)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 2,
        fmt: 0,
        name: "yield",
    }, // 0x88 (136)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 2,
        fmt: 0,
        name: "yield_star",
    }, // 0x89 (137)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 2,
        fmt: 0,
        name: "async_yield_star",
    }, // 0x8a (138)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "await",
    }, // 0x8b (139)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "neg",
    }, // 0x8c (140)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "plus",
    }, // 0x8d (141)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "dec",
    }, // 0x8e (142)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "inc",
    }, // 0x8f (143)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 2,
        fmt: 0,
        name: "post_dec",
    }, // 0x90 (144)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 2,
        fmt: 0,
        name: "post_inc",
    }, // 0x91 (145)
    OpSpec {
        size: 2,
        n_pop: 0,
        n_push: 0,
        fmt: 7,
        name: "dec_loc",
    }, // 0x92 (146)
    OpSpec {
        size: 2,
        n_pop: 0,
        n_push: 0,
        fmt: 7,
        name: "inc_loc",
    }, // 0x93 (147)
    OpSpec {
        size: 2,
        n_pop: 1,
        n_push: 0,
        fmt: 7,
        name: "add_loc",
    }, // 0x94 (148)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "not",
    }, // 0x95 (149)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "lnot",
    }, // 0x96 (150)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "typeof",
    }, // 0x97 (151)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "delete",
    }, // 0x98 (152)
    OpSpec {
        size: 5,
        n_pop: 0,
        n_push: 1,
        fmt: 23,
        name: "delete_var",
    }, // 0x99 (153)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "mul",
    }, // 0x9a (154)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "div",
    }, // 0x9b (155)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "mod",
    }, // 0x9c (156)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "add",
    }, // 0x9d (157)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "sub",
    }, // 0x9e (158)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "pow",
    }, // 0x9f (159)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "shl",
    }, // 0xa0 (160)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "sar",
    }, // 0xa1 (161)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "shr",
    }, // 0xa2 (162)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "lt",
    }, // 0xa3 (163)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "lte",
    }, // 0xa4 (164)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "gt",
    }, // 0xa5 (165)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "gte",
    }, // 0xa6 (166)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "instanceof",
    }, // 0xa7 (167)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "in",
    }, // 0xa8 (168)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "eq",
    }, // 0xa9 (169)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "neq",
    }, // 0xaa (170)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "strict_eq",
    }, // 0xab (171)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "strict_neq",
    }, // 0xac (172)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "and",
    }, // 0xad (173)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "xor",
    }, // 0xae (174)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "or",
    }, // 0xaf (175)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "is_undefined_or_null",
    }, // 0xb0 (176)
    OpSpec {
        size: 1,
        n_pop: 2,
        n_push: 1,
        fmt: 0,
        name: "private_in",
    }, // 0xb1 (177)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 1,
        name: "push_minus1",
    }, // 0xb2 (178)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 1,
        name: "push_0",
    }, // 0xb3 (179)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 1,
        name: "push_1",
    }, // 0xb4 (180)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 1,
        name: "push_2",
    }, // 0xb5 (181)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 1,
        name: "push_3",
    }, // 0xb6 (182)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 1,
        name: "push_4",
    }, // 0xb7 (183)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 1,
        name: "push_5",
    }, // 0xb8 (184)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 1,
        name: "push_6",
    }, // 0xb9 (185)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 1,
        name: "push_7",
    }, // 0xba (186)
    OpSpec {
        size: 2,
        n_pop: 0,
        n_push: 1,
        fmt: 6,
        name: "push_i8",
    }, // 0xbb (187)
    OpSpec {
        size: 3,
        n_pop: 0,
        n_push: 1,
        fmt: 11,
        name: "push_i16",
    }, // 0xbc (188)
    OpSpec {
        size: 2,
        n_pop: 0,
        n_push: 1,
        fmt: 8,
        name: "push_const8",
    }, // 0xbd (189)
    OpSpec {
        size: 2,
        n_pop: 0,
        n_push: 1,
        fmt: 8,
        name: "fclosure8",
    }, // 0xbe (190)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 0,
        name: "push_empty_string",
    }, // 0xbf (191)
    OpSpec {
        size: 2,
        n_pop: 0,
        n_push: 1,
        fmt: 7,
        name: "get_loc8",
    }, // 0xc0 (192)
    OpSpec {
        size: 2,
        n_pop: 1,
        n_push: 0,
        fmt: 7,
        name: "put_loc8",
    }, // 0xc1 (193)
    OpSpec {
        size: 2,
        n_pop: 1,
        n_push: 1,
        fmt: 7,
        name: "set_loc8",
    }, // 0xc2 (194)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 2,
        name: "get_loc0",
    }, // 0xc3 (195)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 2,
        name: "get_loc1",
    }, // 0xc4 (196)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 2,
        name: "get_loc2",
    }, // 0xc5 (197)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 2,
        name: "get_loc3",
    }, // 0xc6 (198)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 0,
        fmt: 2,
        name: "put_loc0",
    }, // 0xc7 (199)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 0,
        fmt: 2,
        name: "put_loc1",
    }, // 0xc8 (200)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 0,
        fmt: 2,
        name: "put_loc2",
    }, // 0xc9 (201)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 0,
        fmt: 2,
        name: "put_loc3",
    }, // 0xca (202)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 2,
        name: "set_loc0",
    }, // 0xcb (203)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 2,
        name: "set_loc1",
    }, // 0xcc (204)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 2,
        name: "set_loc2",
    }, // 0xcd (205)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 2,
        name: "set_loc3",
    }, // 0xce (206)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 3,
        name: "get_arg0",
    }, // 0xcf (207)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 3,
        name: "get_arg1",
    }, // 0xd0 (208)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 3,
        name: "get_arg2",
    }, // 0xd1 (209)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 3,
        name: "get_arg3",
    }, // 0xd2 (210)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 0,
        fmt: 3,
        name: "put_arg0",
    }, // 0xd3 (211)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 0,
        fmt: 3,
        name: "put_arg1",
    }, // 0xd4 (212)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 0,
        fmt: 3,
        name: "put_arg2",
    }, // 0xd5 (213)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 0,
        fmt: 3,
        name: "put_arg3",
    }, // 0xd6 (214)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 3,
        name: "set_arg0",
    }, // 0xd7 (215)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 3,
        name: "set_arg1",
    }, // 0xd8 (216)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 3,
        name: "set_arg2",
    }, // 0xd9 (217)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 3,
        name: "set_arg3",
    }, // 0xda (218)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 4,
        name: "get_var_ref0",
    }, // 0xdb (219)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 4,
        name: "get_var_ref1",
    }, // 0xdc (220)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 4,
        name: "get_var_ref2",
    }, // 0xdd (221)
    OpSpec {
        size: 1,
        n_pop: 0,
        n_push: 1,
        fmt: 4,
        name: "get_var_ref3",
    }, // 0xde (222)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 0,
        fmt: 4,
        name: "put_var_ref0",
    }, // 0xdf (223)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 0,
        fmt: 4,
        name: "put_var_ref1",
    }, // 0xe0 (224)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 0,
        fmt: 4,
        name: "put_var_ref2",
    }, // 0xe1 (225)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 0,
        fmt: 4,
        name: "put_var_ref3",
    }, // 0xe2 (226)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 4,
        name: "set_var_ref0",
    }, // 0xe3 (227)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 4,
        name: "set_var_ref1",
    }, // 0xe4 (228)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 4,
        name: "set_var_ref2",
    }, // 0xe5 (229)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 4,
        name: "set_var_ref3",
    }, // 0xe6 (230)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "get_length",
    }, // 0xe7 (231)
    OpSpec {
        size: 2,
        n_pop: 1,
        n_push: 0,
        fmt: 9,
        name: "if_false8",
    }, // 0xe8 (232)
    OpSpec {
        size: 2,
        n_pop: 1,
        n_push: 0,
        fmt: 9,
        name: "if_true8",
    }, // 0xe9 (233)
    OpSpec {
        size: 2,
        n_pop: 0,
        n_push: 0,
        fmt: 9,
        name: "goto8",
    }, // 0xea (234)
    OpSpec {
        size: 3,
        n_pop: 0,
        n_push: 0,
        fmt: 12,
        name: "goto16",
    }, // 0xeb (235)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 14,
        name: "call0",
    }, // 0xec (236)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 14,
        name: "call1",
    }, // 0xed (237)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 14,
        name: "call2",
    }, // 0xee (238)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 14,
        name: "call3",
    }, // 0xef (239)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "is_undefined",
    }, // 0xf0 (240)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "is_null",
    }, // 0xf1 (241)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "typeof_is_undefined",
    }, // 0xf2 (242)
    OpSpec {
        size: 1,
        n_pop: 1,
        n_push: 1,
        fmt: 0,
        name: "typeof_is_function",
    }, // 0xf3 (243)
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_builtin_atoms_table_invariants() {
        assert_eq!(BUILTIN_ATOMS.len(), 211);
        assert_eq!(BUILTIN_ATOMS[0], "");
        assert_eq!(BUILTIN_ATOMS[1], "null");
        assert_eq!(BUILTIN_ATOMS[210], "Symbol.asyncIterator");
    }

    #[test]
    fn test_rt_opcodes_table_sizes_and_names_are_well_formed() {
        assert_eq!(RT_OPCODES.len(), 244);
        assert_eq!(RT_OPCODES[0].name, "invalid");
        assert_eq!(RT_OPCODES[0xf3].name, "typeof_is_function");
        for (op, spec) in RT_OPCODES.iter().enumerate() {
            assert!(
                (1..=10).contains(&spec.size),
                "opcode 0x{:02x} has invalid size {}",
                op,
                spec.size
            );
            assert!(!spec.name.is_empty(), "opcode 0x{:02x} missing name", op);
        }
    }

    #[test]
    fn test_short_call_opcodes_stack_metadata() {
        // call0..call3 (0xec..=0xef) all have size 1 and push 1 return value
        for spec in &RT_OPCODES[0xEC..=0xEF] {
            assert_eq!(spec.size, 1);
            assert_eq!(spec.n_push, 1);
        }
    }
}
