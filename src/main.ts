import { createApp } from "vue";
import App from "./App.vue";
import { installCrashReports } from "./lib/crash";
import "./style.css";

const app = createApp(App);
installCrashReports(app);
app.mount("#app");
