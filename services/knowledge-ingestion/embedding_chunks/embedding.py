import fitz  # PyMuPDF
import re
from typing import List, Dict, Tuple
from dataclasses import dataclass
"""

This is used to chunk its functions to chunk PDFs

"""

@dataclass
class PDFChunk:
    """Data class for PDF chunks"""
    text: str
    chunk_index: int
    page_num: int
    context_type: str  # 'header', 'subheader', 'table', 'paragraph', 'mixed'
    source_header: str = ""
    source_subheader: str = ""


class PDFStructureDetector:
    """Detect PDF structure: headers, subheaders, tables, paragraphs"""
    
    def __init__(self):
        self.header_pattern = re.compile(r'^[A-Z][A-Z\s]{2,}$')
        self.subheader_pattern = re.compile(r'^[A-Z][A-Za-z\s]{2,}[.:!?]?$')
    
    def detect_header(self, text: str) -> bool:
        """Detect if text is a header (all caps, short)"""
        if len(text) < 50 and text.isupper():
            return True
        return False
    
    def detect_subheader(self, text: str) -> bool:
        """Detect if text is a subheader"""
        if 10 < len(text) < 100 and text[0].isupper():
            # Check if it ends with punctuation or has numbering
            if text.endswith(('.', ':', '?', '!')) or re.match(r'^\d+\.', text):
                return True
        return False
    
    def detect_table(self, lines: List[str]) -> bool:
        """Detect if text block is a table"""
        if len(lines) < 2:
            return False
        
        # Check for tab-separated or pipe-separated data
        pipe_count = sum(1 for line in lines if '|' in line)
        tab_count = sum(1 for line in lines if '\t' in line)
        
        return pipe_count > len(lines) / 2 or tab_count > len(lines) / 2
    
    def get_context_type(self, text: str, lines: List[str]) -> str:
        """Determine the type of content"""
        if self.detect_header(text):
            return 'header'
        elif self.detect_subheader(text):
            return 'subheader'
        elif self.detect_table(lines):
            return 'table'
        else:
            return 'paragraph'


class PDFExtractor:
    """Extract text from PDF with structure awareness"""
    
    def __init__(self):
        self.detector = PDFStructureDetector()
        self.current_header = ""
        self.current_subheader = ""
    
    def extract_text_with_structure(self, pdf_path: str) -> List[Dict]:
        """Extract text maintaining document structure"""
        doc = fitz.open(pdf_path)
        blocks = []
        
        for page_num, page in enumerate(doc):
            text_dict = page.get_text("dict")
            
            for block in text_dict["blocks"]:
                if block["type"] == 0:  # Text block
                    text = block["lines"][0]["spans"][0]["text"] if block["lines"] else ""
                    
                    if not text.strip():
                        continue
                    
                    # Update context
                    if self.detector.detect_header(text):
                        self.current_header = text
                        self.current_subheader = ""
                    elif self.detector.detect_subheader(text):
                        self.current_subheader = text
                    
                    blocks.append({
                        'text': text,
                        'page': page_num,
                        'header': self.current_header,
                        'subheader': self.current_subheader,
                        'type': self.detector.get_context_type(text, text.split('\n'))
                    })
        
        return blocks
    
    def extract_text_simple(self, pdf_path: str) -> str:
        """Simple text extraction"""
        doc = fitz.open(pdf_path)
        text = ""
        for page in doc:
            text += page.get_text()
        return text


class ContextAwareChunker:
    """Chunk text while preserving context and structure"""
    
    def __init__(self, chunk_size: int = 500, overlap: int = 50):
        self.chunk_size = chunk_size
        self.overlap = overlap
        self.detector = PDFStructureDetector()
    
    def chunk_by_context(self, blocks: List[Dict]) -> List[PDFChunk]:
        """Chunk text blocks by context (headers, subheaders, paragraphs)"""
        chunks = []
        chunk_index = 0
        current_chunk = ""
        current_header = ""
        current_subheader = ""
        current_page = 0
        current_type = "paragraph"
        
        for block in blocks:
            text = block['text'].strip()
            if not text:
                continue
            
            # Update context
            current_header = block.get('header', current_header)
            current_subheader = block.get('subheader', current_subheader)
            current_page = block.get('page', 0)
            current_type = block.get('type', 'paragraph')
            
            # If this is a header or subheader, save current chunk and start new one
            if current_type in ['header', 'subheader']:
                if current_chunk.strip():
                    chunks.append(PDFChunk(
                        text=current_chunk.strip(),
                        chunk_index=chunk_index,
                        page_num=current_page,
                        context_type=current_type,
                        source_header=current_header,
                        source_subheader=current_subheader
                    ))
                    chunk_index += 1
                
                # Add header/subheader as its own chunk
                chunks.append(PDFChunk(
                    text=text,
                    chunk_index=chunk_index,
                    page_num=current_page,
                    context_type=current_type,
                    source_header=current_header,
                    source_subheader=current_subheader
                ))
                chunk_index += 1
                current_chunk = ""
            
            # Add text to current chunk
            elif len(current_chunk) + len(text) < self.chunk_size:
                current_chunk += " " + text if current_chunk else text
            
            # Chunk is full, save it
            else:
                if current_chunk.strip():
                    chunks.append(PDFChunk(
                        text=current_chunk.strip(),
                        chunk_index=chunk_index,
                        page_num=current_page,
                        context_type=current_type,
                        source_header=current_header,
                        source_subheader=current_subheader
                    ))
                    chunk_index += 1
                
                # Start new chunk with overlap
                overlap_text = " ".join(current_chunk.split()[-int(self.overlap/10):])
                current_chunk = overlap_text + " " + text
        
        # Add final chunk
        if current_chunk.strip():
            chunks.append(PDFChunk(
                text=current_chunk.strip(),
                chunk_index=chunk_index,
                page_num=current_page,
                context_type=current_type,
                source_header=current_header,
                source_subheader=current_subheader
            ))
        
        return chunks
    
    def chunk_simple(self, text: str, chunk_size: int = None) -> List[str]:
        """Simple length-based chunking"""
        if chunk_size is None:
            chunk_size = self.chunk_size
        
        chunks = []
        start = 0
        while start < len(text):
            end = start + chunk_size
            chunks.append(text[start:end])
            start += chunk_size - self.overlap
        
        return chunks


class PDFProcessor:
    """Main processor combining extraction and chunking"""
    
    def __init__(self, chunk_size: int = 500, overlap: int = 50):
        self.extractor = PDFExtractor()
        self.chunker = ContextAwareChunker(chunk_size, overlap)
    
    def process(self, pdf_path: str) -> List[PDFChunk]:
        """Process PDF from extraction to chunking"""
        print(f"📖 Extracting structure from: {pdf_path}")
        blocks = self.extractor.extract_text_with_structure(pdf_path)
        print(f"✅ Extracted {len(blocks)} text blocks")
        
        print(f"✂️ Chunking by context...")
        chunks = self.chunker.chunk_by_context(blocks)
        print(f"✅ Created {len(chunks)} context-aware chunks")
        
        return chunks


# Example usage for testing
if __name__ == "__main__":
    processor = PDFProcessor(chunk_size=500, overlap=50)
    
    import argparse

    parser = argparse.ArgumentParser(description="Extract structured PDF chunks.")
    parser.add_argument("pdf_path")
    pdf_path = parser.parse_args().pdf_path
    
    chunks = processor.process(pdf_path)
    
    print(f"\n{'='*80}")
    print(f"📊 Sample chunks:")
    print(f"{'='*80}")
    
    for i, chunk in enumerate(chunks[:3], 1):
        print(f"\n🔹 Chunk {i}:")
        print(f"   Type: {chunk.context_type}")
        print(f"   Header: {chunk.source_header}")
        print(f"   Subheader: {chunk.source_subheader}")
        print(f"   Page: {chunk.page_num}")
        print(f"   Text: {chunk.text[:200]}...")
