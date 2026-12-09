"use strict";

/**
 * ScriptExts.js — the script/LOLBin extensions: interpreted formats that run via a trusted system interpreter
 * (PowerShell, WScript, bash, Python …) rather than as a standalone program.
 *
 * 6.2.0 (3P Matrix, owner 2026-12-09): no longer a list of its own — a VIEW of DangerousExts.js's "script" kind,
 * the one extension list (single source of truth). Kept as a module so its importers stay unchanged.
 *
 * Exposed as:
 *   ScriptExts.set   — Set<string> for O(1) has() lookups
 *   ScriptExts.list  — string[] for includes() / spread usage
 */
import { DangerousExts } from "./DangerousExts.js";

export const ScriptExts = Object.freeze({ list: DangerousExts.SCRIPT.list, set: DangerousExts.SCRIPT.set });
