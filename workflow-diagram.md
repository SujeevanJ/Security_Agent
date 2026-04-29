# Security Agent Workflow Diagram

```mermaid
graph TB
    %% VS Code Extension Layer
    subgraph "VS Code Extension"
        A[User Opens File] --> B[Extension Activates]
        B --> C[Python Path Detection]
        C --> D[Backend Health Check]
        D --> E[LSP Client Start]
        E --> F[Status Bar Active]
    end

    %% Python Path Resolution
    subgraph "Python Path Resolution"
        C --> G{Settings Path?}
        G -->|Yes| H[Use Settings Path]
        G -->|No| I{.venv/Windows?}
        I -->|Yes| J[.venv/Scripts/python.exe]
        I -->|No| K{.venv/Unix?}
        K -->|Yes| L[.venv/bin/python]
        K -->|No| M[System Python]
    end

    %% Backend Health Check
    subgraph "Backend Health"
        D --> N{Backend Running?}
        N -->|Yes| O[✅ Backend Ready]
        N -->|No| P[⚠️ Warning Message]
        P --> Q[Show Start Command]
    end

    %% LSP Server Layer
    subgraph "LSP Server (Python)"
        E --> R[server.py Starts]
        R --> S[Register Handlers]
        S --> T[Ready for Events]
    end

    %% File Event Handling
    subgraph "File Events"
        U[User Saves File] --> V[DID_SAVE Event]
        V --> W{Supported File?}
        W -->|Yes| X[Extract Code]
        W -->|No| Y[Skip Scan]
        X --> Z[Send to /scan]
    end

    %% Backend API Layer
    subgraph "Backend API (FastAPI)"
        Z --> AA[/scan Endpoint]
        AA --> BB[Language Detection]
        BB --> CC[Scanner Engine]
        CC --> DD[Return Issues]
    end

    %% Scanner Engine
    subgraph "Scanner Components"
        CC --> EE[Regex Scanner]
        CC --> FF[AST Scanner]
        CC --> GG[Entropy Scanner]
        EE --> HH[Secret Detection]
        FF --> II[Vulnerability Patterns]
        GG --> JJ[High-Entropy Values]
        HH --> KK[Issue Collection]
        II --> KK
        JJ --> KK
    end

    %% Diagnostics Flow
    subgraph "Diagnostics Flow"
        DD --> LL[Publish Diagnostics]
        LL --> MM[Red Underlines in IDE]
        MM --> NN[User Sees Issues]
    end

    %% Code Actions (Lightbulb)
    subgraph "Code Actions"
        NN --> OO[Click Lightbulb]
        OO --> PP{Action Type}
        PP -->|Expert Review| QQ[Full File Review]
        PP -->|Expert Fix| RR[Line-specific Fix]
        PP -->|Explain| SS[Issue Explanation]
    end

    %% AI Suggestion Flow
    subgraph "AI Suggestion Engine"
        QQ --> TT[/suggest Endpoint]
        RR --> TT
        SS --> TT
        TT --> UU[RAG Context Retrieval]
        UU --> VV[Model Selection]
        VV --> WW{Mode}
        WW -->|Senior| XX[Phi-3 Mini]
        WW -->|Junior| YY[Simple Language]
        WW -->|Expert| ZZ[Detailed Analysis]
        XX --> AAA[Generate Suggestion]
        YY --> AAA
        ZZ --> AAA
        AAA --> BBB[Return Expert Advice]
    end

    %% RAG Knowledge Base
    subgraph "Knowledge Base"
        UU --> CCC[LanceDB Vector Store]
        CCC --> DDD[OWASP Standards]
        CCC --> EEE[Security Patterns]
        CCC --> FFF[Best Practices]
        DDD --> GGG[Context Enrichment]
        EEE --> GGG
        FFF --> GGG
        GGG --> AAA
    end

    %% Fix Application
    subgraph "Fix Application"
        BBB --> HHH{Has Fix Code?}
        HHH -->|Yes| III[Apply Text Edit]
        HHH -->|No| JJJ[Show Explanation]
        III --> KKK[File Updated]
        JJJ --> LLL[Output Panel]
        KKK --> MMM[User Reviews Change]
    end

    %% Output and Feedback
    subgraph "User Feedback"
        BBB --> NNN[Output Panel Report]
        LLL --> NNN
        MMM --> OOO[Save Trigger]
        OOO --> V
        NNN --> PPP[User Learns]
    end

    %% Git Integration
    subgraph "Git Pre-commit"
        QQQ[Git Commit] --> RRR[Pre-commit Hook]
        RRR --> SSS[/scan-commit Endpoint]
        SSS --> TTT[Parse Diff]
        TTT --> UUU[Scan Only New Lines]
        UUU --> VVV{Issues Found?}
        VVV -->|Yes| WWW[Block Commit]
        VVV -->|No| XXX[Allow Commit]
        WWW --> YYY[Show Issues]
        XXX --> ZZZ[Commit Succeeds]
    end

    %% Styling
    classDef extension fill:#e1f5fe,stroke:#01579b,stroke-width:2px
    classDef backend fill:#f3e5f5,stroke:#4a148c,stroke-width:2px
    classDef scanner fill:#e8f5e8,stroke:#2e7d32,stroke-width:2px
    classDef ai fill:#fff3e0,stroke:#e65100,stroke-width:2px
    classDef user fill:#fce4ec,stroke:#880e4f,stroke-width:2px

    class A,B,C,D,E,F extension
    class AA,BB,CC,DD backend
    class EE,FF,GG,HH,II,JJ,KK scanner
    class UU,VV,WW,XX,YY,ZZ,AAA,BBB ai
    class U,NN,OO,QQ,RR,SS,MMM,PPP,QQQ,RRR,WWW,XXX user
```

## Workflow Summary

This diagram illustrates the complete Security Agent workflow:

1. **Extension Activation**: VS Code extension starts, detects Python environment, checks backend health
2. **File Monitoring**: LSP server monitors file save events for supported languages
3. **Security Scanning**: Backend API performs multi-layer scanning (regex, AST, entropy)
4. **Diagnostics**: Issues are displayed as red underlines in the IDE
5. **AI-Powered Fixes**: Users can request expert reviews, specific fixes, or explanations
6. **RAG Enhancement**: AI suggestions are enhanced with knowledge from security standards
7. **Git Integration**: Pre-commit hooks scan only new code to prevent security issues

The system provides real-time security feedback with contextual AI assistance for remediation.
