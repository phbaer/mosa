export { };

declare global {
    interface Window {
        __env__: {
            MOSA_CONTEXT_PATH: string;
            MOSA_FRONTEND_URL: string;
            MOSA_DEV_DISABLE_AUTH: string;
            MOSA_DEFAULT_PROJECT_FILTER: string;
            MOSA_CUTOFF_PRESET_DAYS: string;
            MOSA_JIRA_CREATE_URL: string;
        };
    }
}
